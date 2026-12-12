package issuance

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type FiscalCredentialRepository struct{}

func NewFiscalCredentialRepository() *FiscalCredentialRepository {
	return &FiscalCredentialRepository{}
}

// ProcessingCredential describes the locked credential state needed to admit a
// processing lease. It is blocked with FOR SHARE together with its current version.
type ProcessingCredential struct {
	CredentialID      string
	CryptoEnvironment string
	Version           int64
	DEKVersion        int64
}

func (r *FiscalCredentialRepository) LockAvailableForProcessing(ctx context.Context, tx pgx.Tx, tenantID, credentialID string, environment ARCAEnvironment) (ProcessingCredential, error) {
	var credential ProcessingCredential
	err := tx.QueryRow(ctx, `SELECT c.id::text, c.crypto_environment, cv.version, cv.dek_version
		FROM fiscal_credential c
		JOIN credential_version cv
		  ON cv.credential_id = c.id AND cv.version = c.current_version
		WHERE c.id = $1::uuid AND c.tenant_id = $2::uuid AND c.arca_environment = $3
		  AND c.state = 'active' AND c.current_version IS NOT NULL
		  AND cv.state = 'available'
		FOR SHARE OF c, cv`,
		credentialID, tenantID, string(environment)).Scan(
		&credential.CredentialID, &credential.CryptoEnvironment,
		&credential.Version, &credential.DEKVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProcessingCredential{}, ErrInvalidFiscalCredential
	}
	if err != nil {
		return ProcessingCredential{}, fmt.Errorf("lock fiscal credential for processing: %w", err)
	}
	return credential, nil
}

func (r *FiscalCredentialRepository) LockActiveForIssuance(ctx context.Context, tx pgx.Tx, tenantID, credentialID string, environment ARCAEnvironment) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM fiscal_credential
		WHERE id = $1::uuid AND tenant_id = $2::uuid AND arca_environment = $3
		  AND state = 'active' AND current_version IS NOT NULL
		FOR SHARE`, credentialID, tenantID, string(environment)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidFiscalCredential
	}
	if err != nil {
		return fmt.Errorf("lock fiscal credential: %w", err)
	}
	return nil
}
