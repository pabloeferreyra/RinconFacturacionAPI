package management

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type APIKey struct {
	ID              string
	ApplicationID   string
	TenantID        string
	KeyHash         []byte
	HashKeyVersion  int16
	KeyPrefix       string
	State           string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastUsedAt      *time.Time
	ExpiresAt       *time.Time
	RevokedAt       *time.Time
	RevokedReason   *string
	ReplacedByKeyID *string
}

type APIKeyRepository struct{}

func NewAPIKeyRepository() *APIKeyRepository {
	return &APIKeyRepository{}
}

func (r *APIKeyRepository) Get(ctx context.Context, tx pgx.Tx, id string) (APIKey, error) {
	return r.lockOrGet(ctx, tx, id, false)
}

func (r *APIKeyRepository) Lock(ctx context.Context, tx pgx.Tx, id string) (APIKey, error) {
	return r.lockOrGet(ctx, tx, id, true)
}

func (r *APIKeyRepository) lockOrGet(ctx context.Context, tx pgx.Tx, id string, lock bool) (APIKey, error) {
	query := `SELECT id::text, application_id::text, tenant_id::text, key_hash, hash_key_version,
		key_prefix, state, created_at, updated_at, last_used_at, expires_at, revoked_at,
		revoked_reason, replaced_by_key_id FROM api_key WHERE id = $1::uuid`
	if lock {
		query += " FOR UPDATE"
	}
	var key APIKey
	var lastUsed, expiresAt, revokedAt *time.Time
	var revokedReason, replacedBy *string
	err := tx.QueryRow(ctx, query, id).Scan(
		&key.ID, &key.ApplicationID, &key.TenantID, &key.KeyHash, &key.HashKeyVersion,
		&key.KeyPrefix, &key.State, &key.CreatedAt, &key.UpdatedAt, &lastUsed, &expiresAt,
		&revokedAt, &revokedReason, &replacedBy,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIKey{}, ErrNotFound
	}
	if err != nil {
		return APIKey{}, fmt.Errorf("get API key: %w", err)
	}
	key.LastUsedAt = lastUsed
	key.ExpiresAt = expiresAt
	key.RevokedAt = revokedAt
	key.RevokedReason = revokedReason
	key.ReplacedByKeyID = replacedBy
	return key, nil
}

func (r *APIKeyRepository) Insert(ctx context.Context, tx pgx.Tx, key APIKey) error {
	_, err := tx.Exec(ctx, `INSERT INTO api_key
		(id, application_id, tenant_id, key_hash, hash_key_version, key_prefix, state, expires_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'active', $7)`,
		key.ID, key.ApplicationID, key.TenantID, key.KeyHash, key.HashKeyVersion, key.KeyPrefix, key.ExpiresAt,
	)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}

func (r *APIKeyRepository) Revoke(ctx context.Context, tx pgx.Tx, id, reason string, replacedBy *string, revokedAt time.Time) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE api_key
		SET state = 'revoked', revoked_at = $2, revoked_reason = $3, replaced_by_key_id = $4, updated_at = $2
		WHERE id = $1::uuid AND state = 'active'`, id, revokedAt, reason, replacedBy)
	if err != nil {
		return false, mapPgError(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (r *APIKeyRepository) LockActiveByTenant(ctx context.Context, tx pgx.Tx, tenantID string) ([]string, error) {
	return lockActiveKeys(ctx, tx, "tenant_id", tenantID)
}

func (r *APIKeyRepository) LockActiveByApplication(ctx context.Context, tx pgx.Tx, applicationID string) ([]string, error) {
	return lockActiveKeys(ctx, tx, "application_id", applicationID)
}

func lockActiveKeys(ctx context.Context, tx pgx.Tx, column, id string) ([]string, error) {
	query := `SELECT id::text FROM api_key WHERE ` + column + ` = $1::uuid AND state = 'active' ORDER BY id FOR UPDATE`
	rows, err := tx.Query(ctx, query, id)
	if err != nil {
		return nil, fmt.Errorf("lock active API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, fmt.Errorf("scan active API key: %w", err)
		}
		ids = append(ids, value)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active API keys: %w", err)
	}
	return ids, nil
}

func (r *APIKeyRepository) RevokeByTenant(ctx context.Context, tx pgx.Tx, tenantID string, reason string, revokedAt time.Time) ([]string, error) {
	return revokeActiveKeys(ctx, tx, "tenant_id", tenantID, reason, revokedAt)
}

func (r *APIKeyRepository) RevokeByApplication(ctx context.Context, tx pgx.Tx, applicationID string, reason string, revokedAt time.Time) ([]string, error) {
	return revokeActiveKeys(ctx, tx, "application_id", applicationID, reason, revokedAt)
}

func revokeActiveKeys(ctx context.Context, tx pgx.Tx, column, id, reason string, revokedAt time.Time) ([]string, error) {
	query := `UPDATE api_key SET state = 'revoked', revoked_at = $2, revoked_reason = $3, updated_at = $2
		WHERE ` + column + ` = $1::uuid AND state = 'active' RETURNING id::text`
	rows, err := tx.Query(ctx, query, id, revokedAt, reason)
	if err != nil {
		return nil, fmt.Errorf("revoke active API keys: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, fmt.Errorf("scan revoked API key: %w", err)
		}
		ids = append(ids, value)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate revoked API keys: %w", err)
	}
	return ids, nil
}

func (r *APIKeyRepository) ToResponse(key APIKey) APIKeyResponse {
	return APIKeyResponse{
		ID:              key.ID,
		ApplicationID:   key.ApplicationID,
		TenantID:        key.TenantID,
		KeyPrefix:       key.KeyPrefix,
		State:           key.State,
		HashKeyVersion:  key.HashKeyVersion,
		CreatedAt:       key.CreatedAt,
		UpdatedAt:       key.UpdatedAt,
		ExpiresAt:       key.ExpiresAt,
		RevokedAt:       key.RevokedAt,
		RevokedReason:   key.RevokedReason,
		ReplacedByKeyID: key.ReplacedByKeyID,
		LastUsedAt:      key.LastUsedAt,
	}
}
