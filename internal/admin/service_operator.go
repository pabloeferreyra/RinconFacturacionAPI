package admin

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9._-]{3,64}$`)

type OperatorService struct {
	pool     *pgxpool.Pool
	ops      *OperatorRepository
	sessions *SessionRepository
	audit    *AuditRepository
	now      func() time.Time
}

func NewOperatorService(pool *pgxpool.Pool) *OperatorService {
	return &OperatorService{
		pool:     pool,
		ops:      NewOperatorRepository(),
		sessions: NewSessionRepository(),
		audit:    NewAuditRepository(),
		now:      time.Now,
	}
}

func (s *OperatorService) nowUTC() time.Time { return s.now().UTC() }

func (s *OperatorService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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

func (s *OperatorService) validateUsername(username string) (string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !usernamePattern.MatchString(username) {
		return "", ErrValidation
	}
	return username, nil
}

func (s *OperatorService) validatePassword(password string) error {
	if len(password) < 12 || len(password) > 128 {
		return ErrValidation
	}
	return nil
}

func (s *OperatorService) validateRole(role string) error {
	if role != "viewer" && role != "operator" && role != "admin" {
		return ErrValidation
	}
	return nil
}

func (s *OperatorService) CreateOperator(ctx context.Context, actorID, username, password, role, clientIP, userAgent string) (Operator, error) {
	username, err := s.validateUsername(username)
	if err != nil {
		return Operator{}, err
	}
	if err := s.validatePassword(password); err != nil {
		return Operator{}, err
	}
	if err := s.validateRole(role); err != nil {
		return Operator{}, err
	}
	now := s.nowUTC()
	hash, err := HashPassword(password)
	if err != nil {
		return Operator{}, err
	}
	id, err := newAdminUUID()
	if err != nil {
		return Operator{}, err
	}
	op := Operator{
		ID:                id,
		Username:          username,
		PasswordHash:      hash,
		Role:              role,
		State:             "active",
		PasswordChangedAt: now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(900001)`); err != nil {
			return err
		}
		if err := s.ops.Create(ctx, tx, op); err != nil {
			return err
		}
		actor := strPtrOrNil(actorID)
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_created", OccurredAt: now, Result: "success",
			ActorOperatorID: actor, TargetOperatorID: &op.ID,
			Username: strPtr(username), ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
		})
	})
	if err != nil {
		return Operator{}, err
	}
	return op, nil
}

func (s *OperatorService) GetOperator(ctx context.Context, id string) (Operator, error) {
	var op Operator
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		found, err := s.ops.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		op = found
		return nil
	})
	if err != nil {
		return Operator{}, err
	}
	return op, nil
}

func (s *OperatorService) ListOperators(ctx context.Context) ([]Operator, error) {
	var result []Operator
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		found, err := s.ops.List(ctx, tx)
		if err != nil {
			return err
		}
		result = found
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *OperatorService) SetRole(ctx context.Context, actorID, id, role, clientIP, userAgent string) error {
	if err := s.validateRole(role); err != nil {
		return err
	}
	now := s.nowUTC()
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(900001)`); err != nil {
			return err
		}
		target, err := s.ops.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if target.Role == "admin" && role != "admin" {
			count, err := s.ops.CountActiveAdmins(ctx, tx)
			if err != nil {
				return err
			}
			if count <= 1 {
				return ErrLastAdmin
			}
		}
		if err := s.ops.SetRole(ctx, tx, id, role); err != nil {
			return err
		}
		actor := strPtrOrNil(actorID)
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_role_changed", OccurredAt: now, Result: "success",
			ActorOperatorID: actor, TargetOperatorID: &id,
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent), ReasonCode: strPtr("role_changed"),
		})
	})
}

func (s *OperatorService) SetState(ctx context.Context, actorID, id string, active bool, clientIP, userAgent string) error {
	now := s.nowUTC()
	state := "disabled"
	var disabledAt *time.Time
	if active {
		state = "active"
	} else {
		disabledAt = &now
	}
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(900001)`); err != nil {
			return err
		}
		target, err := s.ops.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if !active && target.Role == "admin" && target.State == "active" {
			count, err := s.ops.CountActiveAdmins(ctx, tx)
			if err != nil {
				return err
			}
			if count <= 1 {
				return ErrLastAdmin
			}
		}
		if err := s.ops.SetState(ctx, tx, id, state, disabledAt); err != nil {
			return err
		}
		if !active {
			if err := s.sessions.RevokeAllForOperator(ctx, tx, id, "operator_disabled", now); err != nil {
				return err
			}
		}
		eventType := "operator_disabled"
		if active {
			eventType = "operator_enabled"
		}
		actor := strPtrOrNil(actorID)
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: eventType, OccurredAt: now, Result: "success",
			ActorOperatorID: actor, TargetOperatorID: &id,
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
		})
	})
}

func (s *OperatorService) ResetPassword(ctx context.Context, actorID, id, password, clientIP, userAgent string) error {
	if err := s.validatePassword(password); err != nil {
		return err
	}
	now := s.nowUTC()
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := s.ops.Get(ctx, tx, id); err != nil {
			return err
		}
		if err := s.ops.UpdatePassword(ctx, tx, id, hash, now); err != nil {
			return err
		}
		if err := s.sessions.RevokeAllForOperator(ctx, tx, id, "password_changed", now); err != nil {
			return err
		}
		actor := strPtrOrNil(actorID)
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_password_changed", OccurredAt: now, Result: "success",
			ActorOperatorID: actor, TargetOperatorID: &id,
			ClientIP: strPtr(clientIP), UserAgent: strPtr(userAgent),
		})
	})
}

func (s *OperatorService) Bootstrap(ctx context.Context, username, password string) error {
	username, err := s.validateUsername(username)
	if err != nil {
		return err
	}
	if err := s.validatePassword(password); err != nil {
		return err
	}
	now := s.nowUTC()
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	id, err := newAdminUUID()
	if err != nil {
		return err
	}
	op := Operator{
		ID:                id,
		Username:          username,
		PasswordHash:      hash,
		Role:              "admin",
		State:             "active",
		PasswordChangedAt: now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE operator IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM operator`).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return ErrConflict
		}
		if err := s.ops.Create(ctx, tx, op); err != nil {
			return err
		}
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_bootstrap_created", OccurredAt: now, Result: "success",
			TargetOperatorID: &op.ID, Username: strPtr(username),
		})
	})
}
