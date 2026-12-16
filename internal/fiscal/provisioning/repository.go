package provisioning

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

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

func (r *Repository) LockTenant(ctx context.Context, tx pgx.Tx, tenantID string) (Tenant, error) {
	var tenant Tenant
	err := tx.QueryRow(ctx, `SELECT id::text, cuit, state FROM tenant WHERE id = $1::uuid FOR UPDATE`, tenantID).Scan(
		&tenant.ID, &tenant.CUIT, &tenant.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrTenantNotFound
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("lock tenant: %w", err)
	}
	return tenant, nil
}

func (r *Repository) FindExisting(ctx context.Context, tx pgx.Tx, tenantID, arcaEnvironment string) (string, bool, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM fiscal_credential
		WHERE tenant_id = $1::uuid AND arca_environment = $2
		ORDER BY created_at LIMIT 1`, tenantID, arcaEnvironment).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("find existing credential: %w", err)
	}
	return id, true, nil
}

func (r *Repository) LockActiveMK(ctx context.Context, tx pgx.Tx, cryptoEnvironment string) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT mk_version FROM mk_lifecycle
		WHERE crypto_environment = $1 AND state = 'active' FOR SHARE`, cryptoEnvironment)
	if err != nil {
		return 0, fmt.Errorf("lock active master key: %w", err)
	}
	defer rows.Close()
	var version int64
	count := 0
	for rows.Next() {
		if err := rows.Scan(&version); err != nil {
			return 0, fmt.Errorf("scan active master key: %w", err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate active master keys: %w", err)
	}
	if count != 1 {
		return 0, ErrMKUnavailable
	}
	return version, nil
}

func (r *Repository) Insert(ctx context.Context, tx pgx.Tx, record Record) error {
	if _, err := tx.Exec(ctx, `INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ($1::uuid, $2::uuid, $3, $4, 'disabled')`,
		record.CredentialID, record.TenantID, record.ARCAEnvironment, record.CryptoEnvironment); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credential_dek
		(credential_id, dek_version, crypto_environment)
		VALUES ($1::uuid, $2, $3)`,
		record.CredentialID, record.DEKVersion, record.CryptoEnvironment); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, 'available')`,
		record.CredentialID, record.CredentialVersion, record.DEKVersion,
		record.Ciphertext, record.ContentNonce, int16(1), record.ContentContext); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE fiscal_credential
		SET state = 'active', current_version = $2, updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'disabled' AND current_version IS NULL`,
		record.CredentialID, record.CredentialVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("activate credential: unexpected row count")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment,
		 wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, 'active')`,
		record.CredentialID, record.DEKVersion, record.MKVersion, record.CryptoEnvironment,
		record.WrappedDEK, record.WrapNonce, int16(1), record.WrapContext, record.Salt); err != nil {
		return err
	}
	return nil
}
