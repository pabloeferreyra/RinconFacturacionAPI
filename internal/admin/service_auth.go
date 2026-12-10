package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sessionAbsoluteTTL = 8 * time.Hour
	sessionIdleTTL     = 30 * time.Minute
	sessionActivityMin = 1 * time.Minute
)

type AuthService struct {
	pool     *pgxpool.Pool
	ops      *OperatorRepository
	sessions *SessionRepository
	throttle *ThrottleRepository
	audit    *AuditRepository
	now      func() time.Time
}

func NewAuthService(pool *pgxpool.Pool) *AuthService {
	return &AuthService{
		pool:     pool,
		ops:      NewOperatorRepository(),
		sessions: NewSessionRepository(),
		throttle: NewThrottleRepository(),
		audit:    NewAuditRepository(),
		now:      time.Now,
	}
}

func (s *AuthService) nowUTC() time.Time { return s.now().UTC() }

func (s *AuthService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func randomToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(encoded))
	return encoded, sum[:], nil
}

func hashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func (s *AuthService) Login(ctx context.Context, username, password, clientIP, userAgent string) (Operator, Session, string, string, error) {
	username = normalizeUsername(username)
	now := s.nowUTC()
	var resultOp Operator
	var resultSess Session
	var resultCSRF string
	var resultTokenRaw string

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("begin login transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	recordFailure := func(actorID *string, reason string) error {
		if err := s.throttle.RecordFailure(ctx, tx, "username", username, now); err != nil {
			return fmt.Errorf("record username throttle: %w", err)
		}
		if err := s.throttle.RecordFailure(ctx, tx, "ip", clientIP, now); err != nil {
			return fmt.Errorf("record ip throttle: %w", err)
		}
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_login_failed", OccurredAt: now, Result: "failure",
			ActorOperatorID: actorID, TargetOperatorID: actorID,
			Username: strPtr(username), ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
			ReasonCode: strPtr(reason),
		}); err != nil {
			return fmt.Errorf("record login failure audit: %w", err)
		}
		return nil
	}

	// Throttle check.
	throttled := false
	for _, key := range []struct {
		typ, val string
	}{{"username", username}, {"ip", clientIP}} {
		rec, err := s.throttle.Get(ctx, tx, key.typ, key.val)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return Operator{}, Session{}, "", "", fmt.Errorf("get throttle: %w", err)
		}
		if err == nil && rec.LockedUntil != nil && rec.LockedUntil.After(now) {
			throttled = true
		}
	}
	if throttled {
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_login_failed", OccurredAt: now, Result: "failure",
			Username: strPtr(username), ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
			ReasonCode: strPtr("throttled"),
		}); err != nil {
			return Operator{}, Session{}, "", "", fmt.Errorf("record throttled login audit: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return Operator{}, Session{}, "", "", fmt.Errorf("commit throttled login audit: %w", err)
		}
		return Operator{}, Session{}, "", "", ErrThrottled
	}

	op, err := s.ops.GetByUsername(ctx, tx, username)
	if errors.Is(err, ErrNotFound) {
		if err := recordFailure(nil, "invalid_credentials"); err != nil {
			return Operator{}, Session{}, "", "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return Operator{}, Session{}, "", "", fmt.Errorf("commit login failure: %w", err)
		}
		_ = dummyPasswordHash
		_, _ = VerifyPassword(password, dummyPasswordHash)
		return Operator{}, Session{}, "", "", ErrInvalidCredentials
	}
	if err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("get operator: %w", err)
	}
	if op.State != "active" {
		actorID := &op.ID
		if err := recordFailure(actorID, "operator_disabled"); err != nil {
			return Operator{}, Session{}, "", "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return Operator{}, Session{}, "", "", fmt.Errorf("commit login failure: %w", err)
		}
		return Operator{}, Session{}, "", "", ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, op.PasswordHash)
	if err != nil || !ok {
		actorID := &op.ID
		if err := recordFailure(actorID, "invalid_credentials"); err != nil {
			return Operator{}, Session{}, "", "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return Operator{}, Session{}, "", "", fmt.Errorf("commit login failure: %w", err)
		}
		return Operator{}, Session{}, "", "", ErrInvalidCredentials
	}

	// Rehash if needed, without changing password_changed_at.
	if NeedsRehash(op.PasswordHash) {
		newHash, err := HashPassword(password)
		if err == nil {
			if err := s.ops.UpdatePassword(ctx, tx, op.ID, newHash, op.PasswordChangedAt); err != nil {
				return Operator{}, Session{}, "", "", fmt.Errorf("rehash password: %w", err)
			}
			op.PasswordHash = newHash
		}
	}

	// Clear username throttle on success.
	if err := s.throttle.Delete(ctx, tx, "username", username); err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("clear username throttle: %w", err)
	}

	tokenRaw, tokenHash, err := randomToken()
	if err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("generate session token: %w", err)
	}
	csrfRaw, csrfHash, err := randomToken()
	if err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("generate csrf token: %w", err)
	}
	sessionID, err := newAdminUUID()
	if err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("generate session id: %w", err)
	}
	sess := Session{
		ID:            sessionID,
		OperatorID:    op.ID,
		TokenHash:     tokenHash,
		CSRFTokenHash: csrfHash,
		CreatedAt:     now,
		LastSeenAt:    now,
		ExpiresAt:     now.Add(sessionAbsoluteTTL),
		IdleExpiresAt: now.Add(sessionIdleTTL),
		ClientIP:      parseIPPtr(clientIP),
		UserAgent:     strPtr(userAgent),
	}
	if err := s.sessions.Create(ctx, tx, sess); err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("create session: %w", err)
	}
	if err := s.audit.Insert(ctx, tx, AuditEvent{
		EventType: "operator_login_succeeded", OccurredAt: now, Result: "success",
		ActorOperatorID: &op.ID, TargetOperatorID: &op.ID, SessionID: &sessionID,
		Username: strPtr(username), ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
	}); err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("record login success audit: %w", err)
	}
	resultOp = op
	resultSess = sess
	resultCSRF = csrfRaw
	resultTokenRaw = tokenRaw

	if err := tx.Commit(ctx); err != nil {
		return Operator{}, Session{}, "", "", fmt.Errorf("commit login: %w", err)
	}
	_ = resultSess.TokenHash
	return resultOp, resultSess, resultTokenRaw, resultCSRF, nil
}

func (s *AuthService) Logout(ctx context.Context, sessionID, actorID, clientIP, userAgent string) error {
	now := s.nowUTC()
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := s.sessions.Revoke(ctx, tx, sessionID, "logout", now); err != nil {
			return err
		}
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_logout", OccurredAt: now, Result: "success",
			ActorOperatorID: strPtrOrNil(actorID), SessionID: strPtr(sessionID),
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
		})
	})
}

func (s *AuthService) ValidateSession(ctx context.Context, rawToken string) (Operator, Session, error) {
	if rawToken == "" {
		return Operator{}, Session{}, ErrSessionInvalid
	}
	now := s.nowUTC()
	var op Operator
	var sess Session
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		sessFound, err := s.sessions.GetByTokenHash(ctx, tx, hashToken(rawToken))
		if err != nil {
			return ErrSessionInvalid
		}
		sess = sessFound
		if sess.RevokedAt != nil {
			return ErrSessionInvalid
		}
		if !sess.ExpiresAt.After(now) || !sess.IdleExpiresAt.After(now) {
			_, _ = s.sessions.Revoke(ctx, tx, sess.ID, "session_expired", now)
			return ErrSessionInvalid
		}
		opFound, err := s.ops.Get(ctx, tx, sess.OperatorID)
		if err != nil {
			return ErrSessionInvalid
		}
		op = opFound
		if op.State != "active" {
			_, _ = s.sessions.Revoke(ctx, tx, sess.ID, "operator_disabled", now)
			return ErrSessionInvalid
		}
		if sess.CreatedAt.Before(op.PasswordChangedAt) {
			_, _ = s.sessions.Revoke(ctx, tx, sess.ID, "password_changed", now)
			return ErrSessionInvalid
		}
		if sess.LastSeenAt.Before(now.Add(-sessionActivityMin)) {
			_, _ = s.sessions.UpdateActivity(ctx, tx, sess.ID, now, sessionIdleTTL)
		}
		return nil
	})
	if err != nil {
		return Operator{}, Session{}, err
	}
	return op, sess, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, sessionID, actorID, reason, clientIP, userAgent string) error {
	now := s.nowUTC()
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		revoked, err := s.sessions.Revoke(ctx, tx, sessionID, reason, now)
		if err != nil {
			return err
		}
		if !revoked {
			return ErrNotFound
		}
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_session_revoked", OccurredAt: now, Result: "success",
			ActorOperatorID: strPtrOrNil(actorID), SessionID: strPtr(sessionID),
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent), ReasonCode: strPtr(reason),
		})
	})
}

func (s *AuthService) RevokeAllSessions(ctx context.Context, operatorID, actorID, reason, clientIP, userAgent string) error {
	now := s.nowUTC()
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if err := s.sessions.RevokeAllForOperator(ctx, tx, operatorID, reason, now); err != nil {
			return err
		}
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_session_revoked", OccurredAt: now, Result: "success",
			ActorOperatorID: strPtrOrNil(actorID), TargetOperatorID: strPtr(operatorID),
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent), ReasonCode: strPtr(reason),
		})
	})
}

func normalizeUsername(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func parseIPPtr(v string) *net.IP {
	if v == "" {
		return nil
	}
	ip := net.ParseIP(v)
	if ip == nil {
		return nil
	}
	return &ip
}

func strPtr(v string) *string {
	if v == "" {
		return nil
	}
	s := v
	return &s
}

func strPtrOrNil(v string) *string {
	if v == "" {
		return nil
	}
	s := v
	return &s
}

func (s *AuthService) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	var result []AuditEvent
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		found, err := s.audit.List(ctx, tx, limit)
		if err != nil {
			return err
		}
		result = found
		return nil
	})
	return result, err
}

func (s *AuthService) ListSessions(ctx context.Context, operatorID string) ([]Session, error) {
	var result []Session
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		found, err := s.sessions.ListByOperator(ctx, tx, operatorID)
		if err != nil {
			return err
		}
		result = found
		return nil
	})
	return result, err
}
