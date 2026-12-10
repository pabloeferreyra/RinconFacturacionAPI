package management

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type Application struct {
	ID         string
	TenantID   string
	Name       string
	State      string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DisabledAt *time.Time
}

type ApplicationRepository struct{}

func NewApplicationRepository() *ApplicationRepository {
	return &ApplicationRepository{}
}

func (r *ApplicationRepository) Get(ctx context.Context, tx pgx.Tx, id string) (Application, error) {
	var app Application
	var disabledAt *time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, name, state, created_at, updated_at, disabled_at
		FROM application WHERE id = $1::uuid`, id).Scan(
		&app.ID, &app.TenantID, &app.Name, &app.State, &app.CreatedAt, &app.UpdatedAt, &disabledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Application{}, ErrNotFound
	}
	if err != nil {
		return Application{}, fmt.Errorf("get application: %w", err)
	}
	app.DisabledAt = disabledAt
	return app, nil
}

func (r *ApplicationRepository) Lock(ctx context.Context, tx pgx.Tx, id string) (Application, error) {
	var app Application
	var disabledAt *time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, name, state, created_at, updated_at, disabled_at
		FROM application WHERE id = $1::uuid FOR UPDATE`, id).Scan(
		&app.ID, &app.TenantID, &app.Name, &app.State, &app.CreatedAt, &app.UpdatedAt, &disabledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Application{}, ErrNotFound
	}
	if err != nil {
		return Application{}, fmt.Errorf("lock application: %w", err)
	}
	app.DisabledAt = disabledAt
	return app, nil
}

func (r *ApplicationRepository) Create(ctx context.Context, tx pgx.Tx, app Application) error {
	_, err := tx.Exec(ctx, `INSERT INTO application (id, tenant_id, name, state)
		VALUES ($1::uuid, $2::uuid, $3, 'active')`, app.ID, app.TenantID, app.Name)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}

func (r *ApplicationRepository) SetState(ctx context.Context, tx pgx.Tx, id, state string, disabledAt *time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE application
		SET state = $2, disabled_at = $3, updated_at = now()
		WHERE id = $1::uuid`, id, state, disabledAt)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *ApplicationRepository) LockActiveKeys(ctx context.Context, tx pgx.Tx, applicationID string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM api_key
		WHERE application_id = $1::uuid AND state = 'active'
		ORDER BY id FOR UPDATE`, applicationID)
	if err != nil {
		return nil, fmt.Errorf("lock application API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan application API key: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate application API keys: %w", err)
	}
	return ids, nil
}

func (r *ApplicationRepository) RevokeActiveKeys(ctx context.Context, tx pgx.Tx, applicationID string, reason string, revokedAt time.Time) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE api_key
		SET state = 'revoked', revoked_at = $2, revoked_reason = $3, updated_at = $2
		WHERE application_id = $1::uuid AND state = 'active'
		RETURNING id::text`, applicationID, revokedAt, reason)
	if err != nil {
		return nil, fmt.Errorf("revoke application API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan revoked application API key: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate revoked application API keys: %w", err)
	}
	return ids, nil
}

func (r *ApplicationRepository) ToResponse(app Application) ApplicationResponse {
	return ApplicationResponse{
		ID:         app.ID,
		TenantID:   app.TenantID,
		Name:       app.Name,
		State:      app.State,
		CreatedAt:  app.CreatedAt,
		UpdatedAt:  app.UpdatedAt,
		DisabledAt: app.DisabledAt,
	}
}
