package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
)

type SessionRepository struct{}

func NewSessionRepository() *SessionRepository { return &SessionRepository{} }

func (r *SessionRepository) Create(ctx context.Context, tx pgx.Tx, s Session) error {
	var ip any
	if s.ClientIP != nil {
		ip = *s.ClientIP
	}
	var ua any
	if s.UserAgent != nil {
		ua = *s.UserAgent
	}
	var revokedAt any
	if s.RevokedAt != nil {
		revokedAt = *s.RevokedAt
	}
	var revokeReason any
	if s.RevokeReason != nil {
		revokeReason = *s.RevokeReason
	}
	_, err := tx.Exec(ctx, `INSERT INTO operator_session
		(id, operator_id, token_hash, csrf_token_hash, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, revoke_reason, client_ip, user_agent)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11::inet, $12)`,
		s.ID, s.OperatorID, s.TokenHash, s.CSRFTokenHash, s.CreatedAt, s.LastSeenAt, s.ExpiresAt, s.IdleExpiresAt,
		revokedAt, revokeReason, ip, ua)
	if err != nil {
		return mapAdminPgError(err)
	}
	return nil
}

func (r *SessionRepository) GetByTokenHash(ctx context.Context, tx pgx.Tx, hash []byte) (Session, error) {
	var s Session
	var revokedAt *time.Time
	var revokeReason *string
	var clientIP *string
	var userAgent *string
	err := tx.QueryRow(ctx, `SELECT id::text, operator_id::text, token_hash, csrf_token_hash, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, revoke_reason, client_ip::text, user_agent
		FROM operator_session WHERE token_hash = $1`, hash).Scan(
		&s.ID, &s.OperatorID, &s.TokenHash, &s.CSRFTokenHash, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt, &s.IdleExpiresAt,
		&revokedAt, &revokeReason, &clientIP, &userAgent)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("get session: %w", err)
	}
	s.RevokedAt = revokedAt
	s.RevokeReason = revokeReason
	if clientIP != nil {
		ip := net.ParseIP(*clientIP)
		s.ClientIP = &ip
	}
	s.UserAgent = userAgent
	return s, nil
}

func (r *SessionRepository) UpdateActivity(ctx context.Context, tx pgx.Tx, id string, now time.Time, idle time.Duration) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE operator_session
		SET last_seen_at = $2, idle_expires_at = $2 + $3::interval
		WHERE id = $1::uuid AND revoked_at IS NULL AND expires_at > $2 AND idle_expires_at > $2`,
		id, now, idle.String())
	if err != nil {
		return false, mapAdminPgError(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (r *SessionRepository) Revoke(ctx context.Context, tx pgx.Tx, id, reason string, now time.Time) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE operator_session
		SET revoked_at = $2, revoke_reason = $3
		WHERE id = $1::uuid AND revoked_at IS NULL`, id, now, reason)
	if err != nil {
		return false, mapAdminPgError(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (r *SessionRepository) RevokeAllForOperator(ctx context.Context, tx pgx.Tx, operatorID, reason string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE operator_session
		SET revoked_at = $2, revoke_reason = $3
		WHERE operator_id = $1::uuid AND revoked_at IS NULL`, operatorID, now, reason)
	if err != nil {
		return mapAdminPgError(err)
	}
	return nil
}

func (r *SessionRepository) ListByOperator(ctx context.Context, tx pgx.Tx, operatorID string) ([]Session, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, operator_id::text, token_hash, csrf_token_hash, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, revoke_reason, client_ip::text, user_agent
		FROM operator_session WHERE operator_id = $1::uuid ORDER BY created_at DESC`, operatorID)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	var result []Session
	for rows.Next() {
		var s Session
		var revokedAt *time.Time
		var revokeReason *string
		var clientIP *string
		var userAgent *string
		if err := rows.Scan(&s.ID, &s.OperatorID, &s.TokenHash, &s.CSRFTokenHash, &s.CreatedAt, &s.LastSeenAt, &s.ExpiresAt, &s.IdleExpiresAt,
			&revokedAt, &revokeReason, &clientIP, &userAgent); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		s.RevokedAt = revokedAt
		s.RevokeReason = revokeReason
		if clientIP != nil {
			ip := net.ParseIP(*clientIP)
			s.ClientIP = &ip
		}
		s.UserAgent = userAgent
		result = append(result, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return result, nil
}
