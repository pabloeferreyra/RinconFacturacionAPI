package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type OperatorRepository struct{}

func NewOperatorRepository() *OperatorRepository { return &OperatorRepository{} }

func (r *OperatorRepository) Create(ctx context.Context, tx pgx.Tx, op Operator) error {
	_, err := tx.Exec(ctx, `INSERT INTO operator
		(id, username, password_hash, role, state, password_changed_at, created_at, updated_at, disabled_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9)`,
		op.ID, op.Username, op.PasswordHash, op.Role, op.State,
		op.PasswordChangedAt, op.CreatedAt, op.UpdatedAt, op.DisabledAt)
	if err != nil {
		return mapAdminPgError(err)
	}
	return nil
}

func (r *OperatorRepository) Get(ctx context.Context, tx pgx.Tx, id string) (Operator, error) {
	var op Operator
	var disabledAt *time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, username, password_hash, role, state,
		password_changed_at, created_at, updated_at, disabled_at
		FROM operator WHERE id = $1::uuid`, id).Scan(
		&op.ID, &op.Username, &op.PasswordHash, &op.Role, &op.State,
		&op.PasswordChangedAt, &op.CreatedAt, &op.UpdatedAt, &disabledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Operator{}, ErrNotFound
	}
	if err != nil {
		return Operator{}, fmt.Errorf("get operator: %w", err)
	}
	op.DisabledAt = disabledAt
	return op, nil
}

func (r *OperatorRepository) GetByUsername(ctx context.Context, tx pgx.Tx, username string) (Operator, error) {
	var op Operator
	var disabledAt *time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, username, password_hash, role, state,
		password_changed_at, created_at, updated_at, disabled_at
		FROM operator WHERE username = $1`, username).Scan(
		&op.ID, &op.Username, &op.PasswordHash, &op.Role, &op.State,
		&op.PasswordChangedAt, &op.CreatedAt, &op.UpdatedAt, &disabledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Operator{}, ErrNotFound
	}
	if err != nil {
		return Operator{}, fmt.Errorf("get operator by username: %w", err)
	}
	op.DisabledAt = disabledAt
	return op, nil
}

func (r *OperatorRepository) List(ctx context.Context, tx pgx.Tx) ([]Operator, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, username, password_hash, role, state,
		password_changed_at, created_at, updated_at, disabled_at
		FROM operator ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("list operators: %w", err)
	}
	defer rows.Close()
	var result []Operator
	for rows.Next() {
		var op Operator
		var disabledAt *time.Time
		if err := rows.Scan(&op.ID, &op.Username, &op.PasswordHash, &op.Role, &op.State,
			&op.PasswordChangedAt, &op.CreatedAt, &op.UpdatedAt, &disabledAt); err != nil {
			return nil, fmt.Errorf("scan operator: %w", err)
		}
		op.DisabledAt = disabledAt
		result = append(result, op)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate operators: %w", err)
	}
	return result, nil
}

func (r *OperatorRepository) SetRole(ctx context.Context, tx pgx.Tx, id, role string) error {
	tag, err := tx.Exec(ctx, `UPDATE operator SET role = $2, updated_at = now() WHERE id = $1::uuid`, id, role)
	if err != nil {
		return mapAdminPgError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *OperatorRepository) SetState(ctx context.Context, tx pgx.Tx, id, state string, disabledAt *time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE operator SET state = $2, disabled_at = $3, updated_at = now() WHERE id = $1::uuid`, id, state, disabledAt)
	if err != nil {
		return mapAdminPgError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *OperatorRepository) UpdatePassword(ctx context.Context, tx pgx.Tx, id, hash string, changedAt time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE operator SET password_hash = $2, password_changed_at = $3, updated_at = $3 WHERE id = $1::uuid`, id, hash, changedAt)
	if err != nil {
		return mapAdminPgError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *OperatorRepository) CountActiveAdmins(ctx context.Context, tx pgx.Tx) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM operator WHERE role = 'admin' AND state = 'active'`).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count active admins: %w", err)
	}
	return count, nil
}

func (r *OperatorRepository) LockActiveAdmins(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT id FROM operator WHERE role = 'admin' AND state = 'active' FOR UPDATE`)
	if err != nil {
		return fmt.Errorf("lock active admins: %w", err)
	}
	rows.Close()
	return nil
}

func mapAdminPgError(err error) error {
	var pgErr interface{ Code() string }
	if errors.As(err, &pgErr) {
		switch pgErr.Code() {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrNotFound
		case "23514":
			return ErrValidation
		}
	}
	return err
}
