package admin

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type AuditRepository struct{}

func NewAuditRepository() *AuditRepository { return &AuditRepository{} }

func (r *AuditRepository) Insert(ctx context.Context, tx pgx.Tx, event AuditEvent) error {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	eventID, err := newAdminUUID()
	if err != nil {
		return fmt.Errorf("generate audit event ID: %w", err)
	}
	var actorID any
	if event.ActorOperatorID != nil {
		actorID = *event.ActorOperatorID
	}
	var targetID any
	if event.TargetOperatorID != nil {
		targetID = *event.TargetOperatorID
	}
	var sessionID any
	if event.SessionID != nil {
		sessionID = *event.SessionID
	}
	var username any
	if event.Username != nil {
		username = *event.Username
	}
	var clientIP any
	if event.ClientIP != nil {
		clientIP = *event.ClientIP
	}
	var userAgent any
	if event.UserAgent != nil {
		userAgent = *event.UserAgent
	}
	var reasonCode any
	if event.ReasonCode != nil {
		reasonCode = *event.ReasonCode
	}
	_, err = tx.Exec(ctx, `INSERT INTO operator_audit_event
		(id, occurred_at, event_type, result, actor_operator_id, target_operator_id, session_id, username, client_ip, user_agent, reason_code)
		VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid, $7::uuid, $8, $9::inet, $10, $11)`,
		eventID, event.OccurredAt, event.EventType, event.Result, actorID, targetID, sessionID, username, clientIP, userAgent, reasonCode)
	if err != nil {
		return fmt.Errorf("insert operator audit event: %w", err)
	}
	return nil
}

func (r *AuditRepository) List(ctx context.Context, tx pgx.Tx, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT id::text, occurred_at, event_type, result, actor_operator_id::text, target_operator_id::text, session_id::text, username, client_ip::text, user_agent, reason_code
		FROM operator_audit_event ORDER BY occurred_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	var result []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var actor, target, session, username, ip, ua, reason *string
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.EventType, &e.Result, &actor, &target, &session, &username, &ip, &ua, &reason); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		e.ActorOperatorID = actor
		e.TargetOperatorID = target
		e.SessionID = session
		e.Username = username
		e.ClientIP = ip
		e.UserAgent = ua
		e.ReasonCode = reason
		result = append(result, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return result, nil
}
