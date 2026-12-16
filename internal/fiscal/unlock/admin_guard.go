package unlock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credentialstore"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/management"
)

// AdministrativeRequest identifies an administrative decryption of one exact
// credential version. It carries no operation, lease or worker authority.
type AdministrativeRequest struct {
	OperatorID        string
	TenantID          string
	CredentialID      string
	IssuerCUIT        string
	ARCAEnvironment   wsaa.ARCAEnvironment
	CryptoEnvironment string
	CredentialVersion int64
	DEKVersion        int64
	MKVersion         int64
}

// AdministrativeAuthorization holds the transaction and row locks that keep an
// administrative access valid during decryption. Every credential read, the
// quarantine and the success audit run on that same transaction.
type AdministrativeAuthorization interface {
	Reauthorize(context.Context) error
	// Store returns the credential store bound to the authorization
	// transaction. It acquires no additional pool connection.
	Store() Store
	// RecordAccess appends the success audit event inside the transaction.
	RecordAccess(context.Context) error
	Commit(context.Context) error
	Rollback(context.Context)
}

// AdministrativeGuard authorizes an administrative credential access without
// an issuance operation, lease or worker.
type AdministrativeGuard interface {
	Authorize(context.Context, AdministrativeRequest) (AdministrativeAuthorization, error)
	Reauthorize(context.Context, AdministrativeRequest) error
}

// AdministrativeGuardService implements the administrative guard with the
// approved PostgreSQL keys and the fixed credential lock order.
type AdministrativeGuardService struct {
	pool *pgxpool.Pool
}

func NewAdministrativeGuardService(pool *pgxpool.Pool) *AdministrativeGuardService {
	return &AdministrativeGuardService{pool: pool}
}

func validateAdministrativeRequest(request AdministrativeRequest) error {
	if _, err := keyring.ParseUUID(request.OperatorID); err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if _, err := keyring.ParseUUID(request.TenantID); err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if _, err := keyring.ParseUUID(request.CredentialID); err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if len(request.IssuerCUIT) != 11 || !digits(request.IssuerCUIT) {
		return ErrInvalidAdministrativeRequest
	}
	if !request.ARCAEnvironment.Valid() {
		return ErrInvalidAdministrativeRequest
	}
	if err := keyring.ValidateEnvironment(request.CryptoEnvironment); err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if request.CredentialVersion < 1 || request.DEKVersion < 1 || request.MKVersion < 1 {
		return ErrInvalidAdministrativeRequest
	}
	return nil
}

func digits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func (g *AdministrativeGuardService) Authorize(ctx context.Context, request AdministrativeRequest) (AdministrativeAuthorization, error) {
	if g == nil || g.pool == nil {
		return nil, fmt.Errorf("administrative guard is not configured")
	}
	if err := validateAdministrativeRequest(request); err != nil {
		return nil, err
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin administrative authorization: %w", err)
	}
	authorization := &administrativeAuthorization{guard: g, tx: tx, request: request}
	if err := g.validateInTx(ctx, tx, request); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return authorization, nil
}

// Reauthorize checks the administrative conditions again in a short transaction.
// It does not decrypt material and does not hold locks after returning.
func (g *AdministrativeGuardService) Reauthorize(ctx context.Context, request AdministrativeRequest) error {
	if g == nil || g.pool == nil {
		return fmt.Errorf("administrative guard is not configured")
	}
	if err := validateAdministrativeRequest(request); err != nil {
		return err
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin administrative reauthorization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := g.validateInTx(ctx, tx, request); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// validateInTx locks and validates operator, tenant, credential and MK. The
// order is fixed: operator -> tenant -> fiscal_credential -> mk_lifecycle.
// DEK, version and wrapper are immutable or rechecked; they are not locked so
// a failed authentication can still quarantine them after this transaction.
func (g *AdministrativeGuardService) validateInTx(ctx context.Context, tx pgx.Tx, request AdministrativeRequest) error {
	var operatorState string
	err := tx.QueryRow(ctx, `SELECT state FROM operator WHERE id = $1::uuid FOR SHARE`, request.OperatorID).Scan(&operatorState)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOperatorUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock administrative operator: %w", err)
	}
	if operatorState != "active" {
		return ErrOperatorDisabled
	}

	var tenantState, tenantCUIT string
	err = tx.QueryRow(ctx, `SELECT state, cuit FROM tenant WHERE id = $1::uuid FOR SHARE`, request.TenantID).Scan(&tenantState, &tenantCUIT)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTenantUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock administrative tenant: %w", err)
	}
	if tenantState != "active" {
		return ErrTenantDisabled
	}
	if tenantCUIT != request.IssuerCUIT {
		return ErrAdministrativeIdentityMismatch
	}

	var credentialTenant, arcaEnvironment, cryptoEnvironment, credentialState string
	var currentVersion *int64
	err = tx.QueryRow(ctx, `SELECT tenant_id::text, arca_environment, crypto_environment, state, current_version
		FROM fiscal_credential WHERE id = $1::uuid FOR SHARE`, request.CredentialID).Scan(
		&credentialTenant, &arcaEnvironment, &cryptoEnvironment, &credentialState, &currentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCredentialUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock administrative credential: %w", err)
	}
	if credentialTenant != request.TenantID {
		return ErrAdministrativeIdentityMismatch
	}
	if arcaEnvironment != string(request.ARCAEnvironment) {
		return ErrARCAEnvironmentMismatch
	}
	if cryptoEnvironment != request.CryptoEnvironment {
		return ErrEnvironmentMismatch
	}
	if credentialState != "active" {
		return ErrCredentialInactive
	}
	if currentVersion == nil || *currentVersion != request.CredentialVersion {
		return ErrAdministrativeVersionMismatch
	}

	var dekEnvironment string
	err = tx.QueryRow(ctx, `SELECT crypto_environment FROM credential_dek
		WHERE credential_id = $1::uuid AND dek_version = $2`,
		request.CredentialID, request.DEKVersion).Scan(&dekEnvironment)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAdministrativeVersionMismatch
	}
	if err != nil {
		return fmt.Errorf("lock administrative DEK: %w", err)
	}
	if dekEnvironment != request.CryptoEnvironment {
		return ErrEnvironmentMismatch
	}

	var versionState string
	var versionDEK int64
	var contextSchema int
	var contentContext, contentNonce, ciphertext []byte
	err = tx.QueryRow(ctx, `SELECT state, dek_version, ctx_schema, ctx_bytes, nonce, ciphertext
		FROM credential_version WHERE credential_id = $1::uuid AND version = $2`,
		request.CredentialID, request.CredentialVersion).Scan(
		&versionState, &versionDEK, &contextSchema, &contentContext, &contentNonce, &ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCredentialUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock administrative credential version: %w", err)
	}
	if versionState != "available" {
		return ErrCredentialQuarantined
	}
	if versionDEK != request.DEKVersion {
		return ErrAdministrativeVersionMismatch
	}
	if contextSchema != int(keyring.ContextSchema) {
		return ErrContextMismatch
	}
	canonicalContentContext, err := keyring.CredentialContentContext(
		request.CryptoEnvironment, request.CredentialID, uint32(request.DEKVersion))
	if err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if !bytes.Equal(contentContext, canonicalContentContext) {
		return ErrContextMismatch
	}
	if len(contentNonce) != keyring.NonceSize {
		return ErrContextMismatch
	}
	contentAAD, err := keyring.AAD(contentContext, request.TenantID)
	if err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if len(contentAAD) != len(contentContext)+16 {
		return ErrInvalidAdministrativeRequest
	}
	if len(ciphertext) < credentialstore.MinCiphertext || len(ciphertext) > credentialstore.MaxCiphertext {
		return ErrInvalidMaterial
	}

	var wrapperID int64
	var wrapperState string
	var wrapperMKVersion int64
	var wrapperSchema int
	var wrapperContext, wrapperNonce, wrappedDEK, salt []byte
	err = tx.QueryRow(ctx, `SELECT id, state, mk_version, ctx_schema, ctx_bytes, nonce, wrapped_dek, salt
		FROM dek_wrapper WHERE credential_id = $1::uuid AND dek_version = $2
		  AND mk_version = $3 AND crypto_environment = $4`,
		request.CredentialID, request.DEKVersion, request.MKVersion, request.CryptoEnvironment).Scan(
		&wrapperID, &wrapperState, &wrapperMKVersion, &wrapperSchema, &wrapperContext, &wrapperNonce, &wrappedDEK, &salt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrWrapperUnavailable
	}
	if err != nil {
		return fmt.Errorf("read administrative DEK wrapper: %w", err)
	}
	if wrapperMKVersion != request.MKVersion || wrapperState != "active" {
		return ErrWrapperUnavailable
	}
	if wrapperSchema != int(keyring.ContextSchema) {
		return ErrContextMismatch
	}
	canonicalWrapperContext, err := keyring.DEKWrapContext(
		request.CryptoEnvironment, request.CredentialID,
		uint32(request.DEKVersion), uint32(request.MKVersion))
	if err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if !bytes.Equal(wrapperContext, canonicalWrapperContext) {
		return ErrContextMismatch
	}
	if len(wrapperNonce) != keyring.NonceSize ||
		len(wrappedDEK) != keyring.KeySize+keyring.TagSize ||
		len(salt) != keyring.SaltSize {
		return ErrWrapperUnavailable
	}
	wrapperAAD, err := keyring.AAD(wrapperContext, request.TenantID)
	if err != nil {
		return ErrInvalidAdministrativeRequest
	}
	if len(wrapperAAD) != len(wrapperContext)+16 {
		return ErrInvalidAdministrativeRequest
	}

	var mkState string
	err = tx.QueryRow(ctx, `SELECT state FROM mk_lifecycle
		WHERE crypto_environment = $1 AND mk_version = $2 FOR SHARE`,
		request.CryptoEnvironment, request.MKVersion).Scan(&mkState)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMKUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock administrative MK: %w", err)
	}
	if mkState != "active" {
		return ErrMKUnavailable
	}

	var lockedWrapperID int64
	var lockedState string
	err = tx.QueryRow(ctx, `SELECT id, state FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2
		  AND mk_version = $3 AND crypto_environment = $4`,
		request.CredentialID, request.DEKVersion, request.MKVersion, request.CryptoEnvironment).Scan(
		&lockedWrapperID, &lockedState)
	if err != nil || lockedWrapperID != wrapperID || lockedState != "active" {
		return ErrWrapperUnavailable
	}
	return nil
}

type administrativeAuthorization struct {
	guard   *AdministrativeGuardService
	tx      pgx.Tx
	request AdministrativeRequest
	closed  bool
}

func (a *administrativeAuthorization) Reauthorize(ctx context.Context) error {
	if a == nil || a.closed {
		return ErrAdministrativeAuthorizationClosed
	}
	return a.guard.validateInTx(ctx, a.tx, a.request)
}

// Store returns the credential store bound to the authorization transaction.
func (a *administrativeAuthorization) Store() Store {
	if a == nil || a.closed {
		return nil
	}
	return credentialstore.NewTx(a.tx)
}

// RecordAccess appends the administrative access audit event inside the
// authorization transaction. A failure prevents the commit and the material is
// discarded by the caller.
func (a *administrativeAuthorization) RecordAccess(ctx context.Context) error {
	if a == nil || a.closed {
		return ErrAdministrativeAuthorizationClosed
	}
	tenantID := a.request.TenantID
	credentialID := a.request.CredentialID
	arcaEnvironment := string(a.request.ARCAEnvironment)
	if err := management.NewAuditRepository().Insert(ctx, a.tx, management.AuditEvent{
		EventType:          "fiscal_credential_accessed",
		OccurredAt:         time.Now().UTC(),
		ActorType:          "operator",
		ActorID:            a.request.OperatorID,
		TenantID:           &tenantID,
		FiscalCredentialID: &credentialID,
		ARCAEnvironment:    &arcaEnvironment,
		Result:             "success",
	}); err != nil {
		return fmt.Errorf("record administrative access: %w", err)
	}
	return nil
}

func (a *administrativeAuthorization) Commit(ctx context.Context) error {
	if a == nil || a.closed {
		return ErrAdministrativeAuthorizationClosed
	}
	err := a.tx.Commit(ctx)
	a.closed = true
	return err
}

func (a *administrativeAuthorization) Rollback(ctx context.Context) {
	if a == nil || a.closed {
		return
	}
	_ = a.tx.Rollback(ctx)
	a.closed = true
}
