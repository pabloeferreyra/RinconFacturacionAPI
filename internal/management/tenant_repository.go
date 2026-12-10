package management

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type Tenant struct {
	ID         string
	CUIT       string
	State      string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DisabledAt *time.Time
}

type TenantRepository struct{}

func NewTenantRepository() *TenantRepository {
	return &TenantRepository{}
}

func (r *TenantRepository) Lock(ctx context.Context, tx pgx.Tx, id string) (Tenant, error) {
	var tenant Tenant
	var disabledAt *time.Time
	err := tx.QueryRow(ctx, `SELECT id::text, cuit, state, created_at, updated_at, disabled_at
		FROM tenant WHERE id = $1::uuid FOR UPDATE`, id).Scan(
		&tenant.ID, &tenant.CUIT, &tenant.State, &tenant.CreatedAt, &tenant.UpdatedAt, &disabledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrNotFound
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("lock tenant: %w", err)
	}
	tenant.DisabledAt = disabledAt
	return tenant, nil
}

func (r *TenantRepository) SetState(ctx context.Context, tx pgx.Tx, id, state string, disabledAt *time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE tenant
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

func (r *TenantRepository) LockActiveKeys(ctx context.Context, tx pgx.Tx, tenantID string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM api_key
		WHERE tenant_id = $1::uuid AND state = 'active'
		ORDER BY id FOR UPDATE`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("lock tenant API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan tenant API key: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tenant API keys: %w", err)
	}
	return ids, nil
}

func (r *TenantRepository) RevokeActiveKeys(ctx context.Context, tx pgx.Tx, tenantID string, reason string, revokedAt time.Time) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE api_key
		SET state = 'revoked', revoked_at = $2, revoked_reason = $3, updated_at = $2
		WHERE tenant_id = $1::uuid AND state = 'active'
		RETURNING id::text`, tenantID, revokedAt, reason)
	if err != nil {
		return nil, fmt.Errorf("revoke tenant API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan revoked tenant API key: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate revoked tenant API keys: %w", err)
	}
	return ids, nil
}

func (r *TenantRepository) ToResponse(tenant Tenant) TenantResponse {
	return TenantResponse{
		ID:         tenant.ID,
		CUIT:       tenant.CUIT,
		State:      tenant.State,
		CreatedAt:  tenant.CreatedAt,
		UpdatedAt:  tenant.UpdatedAt,
		DisabledAt: tenant.DisabledAt,
	}
}
