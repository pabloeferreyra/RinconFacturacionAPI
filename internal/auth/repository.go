package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type database interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

type Repository struct {
	db database
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Lookup(ctx context.Context, keyID string) (KeyRecord, error) {
	var record KeyRecord
	var expiresAt *time.Time
	err := r.db.QueryRow(ctx, `SELECT k.id::text, k.application_id::text, k.tenant_id::text, k.key_hash,
		k.hash_key_version, k.state, k.expires_at, a.state, t.state
		FROM api_key k
		JOIN application a ON a.id = k.application_id AND a.tenant_id = k.tenant_id
		JOIN tenant t ON t.id = k.tenant_id
		WHERE k.id = $1::uuid`, keyID).Scan(
		&record.ID, &record.ApplicationID, &record.TenantID, &record.Hash,
		&record.HashKeyVersion, &record.State, &expiresAt, &record.ApplicationState, &record.TenantState,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return KeyRecord{}, errKeyNotFound
	}
	if err != nil {
		return KeyRecord{}, fmt.Errorf("lookup API key: %w", err)
	}
	record.ExpiresAt = expiresAt
	return record, nil
}

func (r *Repository) RecordRejection(ctx context.Context, record KeyRecord, attemptedKeyID, reason string) error {
	eventID, err := newUUID()
	if err != nil {
		return fmt.Errorf("generate API audit event ID: %w", err)
	}
	var tenantID, applicationID, apiKeyID, attemptedTenantID any
	if record.TenantID != "" {
		tenantID, applicationID, apiKeyID, attemptedTenantID = record.TenantID, record.ApplicationID, record.ID, record.TenantID
	}
	if _, err := r.db.Exec(ctx, `INSERT INTO api_audit_event
		(id,event_type,occurred_at,actor_type,tenant_id,application_id,api_key_id,result,reason_code,attempted_key_id,attempted_tenant_id)
		VALUES ($1::uuid,'api_key_auth_rejected',now(),'client',$2::uuid,$3::uuid,$4::uuid,'failure',$5,$6::uuid,$7::uuid)`,
		eventID, tenantID, applicationID, apiKeyID, reason, attemptedKeyID, attemptedTenantID); err != nil {
		return fmt.Errorf("insert API key rejection audit: %w", err)
	}
	return nil
}

func (r *Repository) TouchLastUsed(ctx context.Context, keyID string, now time.Time) (bool, error) {
	tag, err := r.db.Exec(ctx, `UPDATE api_key
		SET last_used_at = $2, updated_at = $2
		WHERE id = $1::uuid AND state = 'active'
		  AND (last_used_at IS NULL OR last_used_at <= $2::timestamptz - INTERVAL '5 minutes')`, keyID, now)
	if err != nil {
		return false, fmt.Errorf("update API key last used: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := make([]byte, 32)
	hex.Encode(encoded, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}
