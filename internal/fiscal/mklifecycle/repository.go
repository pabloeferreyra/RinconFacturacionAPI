package mklifecycle

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Repository persists MK lifecycle rows and their append-only audit events.
type Repository struct{}

func NewRepository() *Repository { return &Repository{} }

func (r *Repository) LockOperator(ctx context.Context, tx pgx.Tx, operatorID string) (string, error) {
	var state string
	err := tx.QueryRow(ctx, `SELECT state FROM operator WHERE id = $1::uuid FOR SHARE`, operatorID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrOperatorNotFound
	}
	if err != nil {
		return "", fmt.Errorf("lock operator: %w", err)
	}
	return state, nil
}

func (r *Repository) LockLifecycle(ctx context.Context, tx pgx.Tx, cryptoEnvironment string, mkVersion int64) (string, bool, error) {
	var state string
	err := tx.QueryRow(ctx, `SELECT state FROM mk_lifecycle
		WHERE crypto_environment = $1 AND mk_version = $2 FOR UPDATE`,
		cryptoEnvironment, mkVersion).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("lock MK lifecycle: %w", err)
	}
	return state, true, nil
}

func (r *Repository) InsertLifecycle(ctx context.Context, tx pgx.Tx, cryptoEnvironment string, mkVersion int64) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO mk_lifecycle
		(crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, $2, 'active', 0)
		ON CONFLICT (crypto_environment, mk_version) DO NOTHING`,
		cryptoEnvironment, mkVersion)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *Repository) InsertMKEvent(ctx context.Context, tx pgx.Tx, event AuditEvent) error {
	_, err := tx.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_id, crypto_environment,
		 mk_version, result)
		VALUES ($1::uuid, $2, clock_timestamp(), 'operator', $3::uuid, $4, $5, 'success')`,
		event.ID, event.EventType, event.ActorID, event.CryptoEnvironment, event.MKVersion)
	if err != nil {
		return err
	}
	return nil
}
