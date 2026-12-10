package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type ThrottleRepository struct{}

func NewThrottleRepository() *ThrottleRepository { return &ThrottleRepository{} }

func (r *ThrottleRepository) RecordFailure(ctx context.Context, tx pgx.Tx, keyType, keyValue string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO operator_login_throttle
		(key_type, key_value, window_started_at, failed_count, updated_at, locked_until)
		VALUES ($1, $2, $3, 1, $3, NULL)
		ON CONFLICT (key_type, key_value) DO UPDATE
		SET
			window_started_at = CASE
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until > $3
				THEN operator_login_throttle.window_started_at
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until <= $3
				THEN $3
				WHEN operator_login_throttle.window_started_at <= $3 - interval '15 minutes'
				THEN $3
				ELSE operator_login_throttle.window_started_at
			END,
			failed_count = CASE
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until > $3
				THEN operator_login_throttle.failed_count
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until <= $3
				THEN 1
				WHEN operator_login_throttle.window_started_at <= $3 - interval '15 minutes'
				THEN 1
				ELSE operator_login_throttle.failed_count + 1
			END,
			locked_until = CASE
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until > $3
				THEN operator_login_throttle.locked_until
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until <= $3
				THEN NULL
				WHEN operator_login_throttle.window_started_at <= $3 - interval '15 minutes'
				THEN NULL
				WHEN operator_login_throttle.failed_count + 1 >= 5
				THEN $3 + interval '15 minutes'
				ELSE operator_login_throttle.locked_until
			END,
			updated_at = CASE
				WHEN operator_login_throttle.locked_until IS NOT NULL
				     AND operator_login_throttle.locked_until > $3
				THEN operator_login_throttle.updated_at
				ELSE $3
			END`,
		keyType, keyValue, now)
	if err != nil {
		return fmt.Errorf("record throttle failure: %w", err)
	}
	return nil
}

func (r *ThrottleRepository) Get(ctx context.Context, tx pgx.Tx, keyType, keyValue string) (ThrottleRecord, error) {
	var rec ThrottleRecord
	var lockedUntil sql.NullTime
	err := tx.QueryRow(ctx, `SELECT key_type, key_value, window_started_at, failed_count, locked_until, updated_at
		FROM operator_login_throttle WHERE key_type = $1 AND key_value = $2`, keyType, keyValue).Scan(
		&rec.KeyType, &rec.KeyValue, &rec.WindowStartedAt, &rec.FailedCount, &lockedUntil, &rec.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ThrottleRecord{}, ErrNotFound
	}
	if err != nil {
		return ThrottleRecord{}, fmt.Errorf("get throttle: %w", err)
	}
	if lockedUntil.Valid {
		t := lockedUntil.Time
		rec.LockedUntil = &t
	}
	return rec, nil
}

func (r *ThrottleRepository) Delete(ctx context.Context, tx pgx.Tx, keyType, keyValue string) error {
	_, err := tx.Exec(ctx, `DELETE FROM operator_login_throttle WHERE key_type = $1 AND key_value = $2`, keyType, keyValue)
	if err != nil {
		return fmt.Errorf("delete throttle: %w", err)
	}
	return nil
}

func (r *ThrottleRepository) Cleanup(ctx context.Context, tx pgx.Tx, olderThan time.Duration) error {
	_, err := tx.Exec(ctx, `DELETE FROM operator_login_throttle WHERE updated_at < $1`, time.Now().Add(-olderThan))
	if err != nil {
		return fmt.Errorf("cleanup throttle: %w", err)
	}
	return nil
}
