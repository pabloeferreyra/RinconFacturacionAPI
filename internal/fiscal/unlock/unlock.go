package unlock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credentialstore"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

// Admitted is an alias for the issuance-owned lease identity. unlock keeps no
// separate source of truth for this structure.
type Admitted = issuance.Admitted

type Store interface {
	ReadContent(context.Context, credentialstore.ContentKey) (credentialstore.Content, error)
	ReadWrapper(context.Context, credentialstore.WrapperKey) (credentialstore.Wrapper, error)
	WrapperState(context.Context, credentialstore.WrapperKey) (string, error)
	ContentState(context.Context, credentialstore.ContentKey) (string, error)
	QuarantineVersion(context.Context, string, int64) error
	QuarantineWrapper(context.Context, int64) error
}

type Guard interface {
	Check(context.Context, issuance.CryptoUseRequest) error
}

type Keys interface {
	WithKey(uint32, func([]byte) error) error
	Environment() string
}

type Service struct {
	store Store
	guard Guard
	admin AdministrativeGuard
	keys  Keys
}

func New(pool *pgxpool.Pool, keys Keys) *Service {
	return &Service{
		store: credentialstore.New(pool),
		guard: issuance.NewCryptoUseGuardService(pool),
		admin: NewAdministrativeGuardService(pool),
		keys:  keys,
	}
}

// NewWith wires explicit dependencies. It is used by unit tests and by callers
// that already own the repositories.
func NewWith(store Store, guard Guard, keys Keys) *Service {
	return &Service{store: store, guard: guard, keys: keys}
}

// NewWithAdministrative wires the administrative guard for tests and callers
// that already own the repositories.
func NewWithAdministrative(store Store, guard Guard, admin AdministrativeGuard, keys Keys) *Service {
	return &Service{store: store, guard: guard, admin: admin, keys: keys}
}

func validateAdmitted(admitted Admitted) error {
	for _, id := range []string{
		admitted.OperationID, admitted.TenantID, admitted.CredentialID,
		admitted.LeaseID, admitted.AttemptID, admitted.WorkerInstanceID,
		admitted.ProcessEpoch,
	} {
		if _, err := keyring.ParseUUID(id); err != nil {
			return ErrInvalidAdmitted
		}
	}
	if strings.TrimSpace(admitted.WorkerID) == "" || strings.TrimSpace(admitted.IssuerCUIT) == "" {
		return ErrInvalidAdmitted
	}
	if err := keyring.ValidateEnvironment(admitted.CryptoEnvironment); err != nil {
		return ErrInvalidAdmitted
	}
	if admitted.CredentialVersion < 1 || admitted.CredentialVersion > int64(keyring.MaxVersion) ||
		admitted.DEKVersion < 1 || admitted.DEKVersion > int64(keyring.MaxVersion) ||
		admitted.MKVersion < 1 || admitted.MKVersion > int64(keyring.MaxVersion) ||
		admitted.OperationFenceGeneration < 1 {
		return ErrInvalidAdmitted
	}
	if len(admitted.IssuerCUIT) != 11 {
		return ErrInvalidAdmitted
	}
	for i := 0; i < len(admitted.IssuerCUIT); i++ {
		if admitted.IssuerCUIT[i] < '0' || admitted.IssuerCUIT[i] > '9' {
			return ErrInvalidAdmitted
		}
	}
	return nil
}

func (s *Service) check(ctx context.Context, admitted Admitted) error {
	return s.guard.Check(ctx, issuance.CryptoUseRequest{
		OperationID:              admitted.OperationID,
		LeaseID:                  admitted.LeaseID,
		OperationFenceGeneration: admitted.OperationFenceGeneration,
		WorkerInstanceID:         admitted.WorkerInstanceID,
		WorkerID:                 admitted.WorkerID,
		ProcessEpoch:             admitted.ProcessEpoch,
		CryptoEnvironment:        admitted.CryptoEnvironment,
		MKVersion:                admitted.MKVersion,
	})
}

// Reauthorize is the mandatory check immediately before signing with the
// returned Material. It does not touch the plaintext or the key material.
func (s *Service) Reauthorize(ctx context.Context, admitted Admitted) error {
	if s == nil || s.store == nil || s.guard == nil || s.keys == nil {
		return fmt.Errorf("unlock service is not configured")
	}
	if err := validateAdmitted(admitted); err != nil {
		return err
	}
	if s.keys.Environment() != admitted.CryptoEnvironment {
		return ErrEnvironmentMismatch
	}
	return s.check(ctx, admitted)
}

// Unlock decrypts exactly the version admitted by the lease. It checks ownership
// before reading, before using the MK and before returning plaintext.
func (s *Service) Unlock(ctx context.Context, admitted Admitted) (*credential.Material, error) {
	if s == nil || s.store == nil || s.guard == nil || s.keys == nil {
		return nil, fmt.Errorf("unlock service is not configured")
	}
	if err := validateAdmitted(admitted); err != nil {
		return nil, err
	}
	if s.keys.Environment() != admitted.CryptoEnvironment {
		return nil, ErrEnvironmentMismatch
	}
	if err := s.check(ctx, admitted); err != nil {
		return nil, err
	}
	return s.unlockMaterial(ctx, admitted)
}

func (s *Service) unlockMaterial(ctx context.Context, admitted Admitted) (*credential.Material, error) {
	// The issuance path keeps the pool-backed store and the issuance guard.
	material, _, err := s.unlockMaterialWithStore(ctx, s.store, admitted, func(ctx context.Context) error {
		return s.check(ctx, admitted)
	})
	return material, err
}

// unlockMaterialWithStore decrypts with the given store. The administrative
// path passes a store bound to the guard transaction, so every read and every
// quarantine runs on the locked connection. The returned boolean reports that
// a quarantine row was written and must be committed by the caller.
func (s *Service) unlockMaterialWithStore(ctx context.Context, store Store, admitted Admitted, check func(context.Context) error) (*credential.Material, bool, error) {
	if s == nil || store == nil || s.keys == nil {
		return nil, false, fmt.Errorf("unlock service is not configured")
	}
	if check == nil {
		return nil, false, fmt.Errorf("unlock authorization is not configured")
	}
	if s.keys.Environment() != admitted.CryptoEnvironment {
		return nil, false, ErrEnvironmentMismatch
	}

	contentKey := credentialstore.ContentKey{
		CredentialID:      admitted.CredentialID,
		CredentialVersion: admitted.CredentialVersion,
		DEKVersion:        admitted.DEKVersion,
		CryptoEnvironment: admitted.CryptoEnvironment,
	}
	content, err := store.ReadContent(ctx, contentKey)
	if err != nil {
		return nil, false, err
	}
	if !sameUUID(content.TenantID, admitted.TenantID) {
		return nil, false, ErrTenantMismatch
	}
	if content.State == "quarantined" {
		return nil, false, ErrCredentialQuarantined
	}
	contentContext, err := keyring.CredentialContentContext(
		admitted.CryptoEnvironment, admitted.CredentialID, uint32(admitted.DEKVersion))
	if err != nil {
		return nil, false, ErrInvalidAdmitted
	}
	if !bytes.Equal(contentContext, content.Context) {
		quarantined, err := s.quarantineVersion(ctx, store, admitted, ErrContextMismatch)
		return nil, quarantined, err
	}

	wrapperKey := credentialstore.WrapperKey{
		CredentialID:      admitted.CredentialID,
		DEKVersion:        admitted.DEKVersion,
		MKVersion:         admitted.MKVersion,
		CryptoEnvironment: admitted.CryptoEnvironment,
	}
	wrapper, err := store.ReadWrapper(ctx, wrapperKey)
	if err != nil {
		return nil, false, err
	}
	if !usableWrapperState(wrapper.State) {
		return nil, false, ErrWrapperUnavailable
	}
	wrapperContext, err := keyring.DEKWrapContext(
		admitted.CryptoEnvironment, admitted.CredentialID,
		uint32(admitted.DEKVersion), uint32(admitted.MKVersion))
	if err != nil {
		return nil, false, ErrInvalidAdmitted
	}
	if !bytes.Equal(wrapperContext, wrapper.Context) {
		quarantined, err := s.quarantineWrapper(ctx, store, wrapper.ID, ErrContextMismatch)
		return nil, quarantined, err
	}

	// Revalidate ownership immediately before the MK is used.
	if err := check(ctx); err != nil {
		return nil, false, err
	}

	kekContext, err := keyring.KEKContext(admitted.CryptoEnvironment, uint32(admitted.MKVersion))
	if err != nil {
		return nil, false, ErrInvalidAdmitted
	}
	wrapAAD, err := keyring.AAD(wrapper.Context, admitted.TenantID)
	if err != nil {
		return nil, false, err
	}
	var dek []byte
	err = s.keys.WithKey(uint32(admitted.MKVersion), func(mk []byte) error {
		kek, err := keyring.DeriveKEK(mk, wrapper.Salt, kekContext)
		if err != nil {
			return err
		}
		defer keyring.Zero(kek)
		opened, err := keyring.Open(kek, wrapper.Nonce, wrapper.WrappedDEK, wrapAAD)
		if err != nil {
			return err
		}
		dek = opened
		return nil
	})
	if err != nil {
		if errors.Is(err, keyring.ErrAuthentication) {
			quarantined, err := s.quarantineWrapper(ctx, store, wrapper.ID, ErrAuthentication)
			return nil, quarantined, err
		}
		return nil, false, err
	}
	if len(dek) != keyring.KeySize {
		keyring.Zero(dek)
		return nil, false, ErrAuthentication
	}
	defer keyring.Zero(dek)

	// The last ownership gate runs after decryption and before plaintext leaves
	// this function.
	if err := check(ctx); err != nil {
		return nil, false, err
	}
	state, err := store.WrapperState(ctx, wrapperKey)
	if err != nil {
		return nil, false, err
	}
	if !usableWrapperState(state) {
		return nil, false, ErrWrapperUnavailable
	}
	contentState, err := store.ContentState(ctx, contentKey)
	if err != nil {
		return nil, false, err
	}
	if contentState == "quarantined" {
		return nil, false, ErrCredentialQuarantined
	}
	if contentState != "available" {
		return nil, false, credentialstore.ErrCredentialUnavailable
	}

	contentAAD, err := keyring.AAD(content.Context, admitted.TenantID)
	if err != nil {
		return nil, false, err
	}
	plaintext, err := keyring.Open(dek, content.Nonce, content.Ciphertext, contentAAD)
	if err != nil {
		if errors.Is(err, keyring.ErrAuthentication) {
			quarantined, err := s.quarantineVersion(ctx, store, admitted, ErrAuthentication)
			return nil, quarantined, err
		}
		return nil, false, err
	}
	defer keyring.Zero(plaintext)
	if len(plaintext) == 0 || len(plaintext) > credential.MaxEnvelopeSize {
		return nil, false, ErrInvalidMaterial
	}
	if err := check(ctx); err != nil {
		return nil, false, err
	}

	material, err := credential.Decode(plaintext, credential.Expected{IssuerCUIT: admitted.IssuerCUIT}, credential.Options{})
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidMaterial, err)
	}
	return material, false, nil
}

// CredentialUnlockRequest identifies one persisted fiscal credential that an
// administrative command needs to decrypt without an issuance lease. It does
// not carry operation, lease or worker authority.
type CredentialUnlockRequest struct {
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

func (r CredentialUnlockRequest) administrative() AdministrativeRequest {
	return AdministrativeRequest{
		OperatorID:        r.OperatorID,
		TenantID:          r.TenantID,
		CredentialID:      r.CredentialID,
		IssuerCUIT:        r.IssuerCUIT,
		ARCAEnvironment:   r.ARCAEnvironment,
		CryptoEnvironment: r.CryptoEnvironment,
		CredentialVersion: r.CredentialVersion,
		DEKVersion:        r.DEKVersion,
		MKVersion:         r.MKVersion,
	}
}

func (r CredentialUnlockRequest) validate() error {
	return validateAdministrativeRequest(r.administrative())
}

// UnlockCredential decrypts a persisted credential for an administrative
// command. It uses the administrative guard, not the issuance lease guard.
func (s *Service) UnlockCredential(ctx context.Context, req CredentialUnlockRequest) (*credential.Material, error) {
	if s == nil || s.store == nil || s.keys == nil || s.admin == nil {
		return nil, fmt.Errorf("unlock service is not configured")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	if s.keys.Environment() != req.CryptoEnvironment {
		return nil, ErrEnvironmentMismatch
	}
	authorization, err := s.admin.Authorize(ctx, req.administrative())
	if err != nil {
		return nil, err
	}
	defer authorization.Rollback(ctx)

	admitted := Admitted{
		TenantID:          req.TenantID,
		CredentialID:      req.CredentialID,
		IssuerCUIT:        req.IssuerCUIT,
		CryptoEnvironment: req.CryptoEnvironment,
		CredentialVersion: req.CredentialVersion,
		DEKVersion:        req.DEKVersion,
		MKVersion:         req.MKVersion,
	}
	// The store is bound to the authorization transaction: reads, quarantine
	// and audit share the locked connection and need no extra pool connection.
	material, quarantined, err := s.unlockMaterialWithStore(
		ctx, authorization.Store(), admitted, authorization.Reauthorize)
	if err != nil {
		if quarantined {
			// The quarantine must survive the failure. Commit it without the
			// success audit event.
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			if commitErr := authorization.Commit(cctx); commitErr != nil {
				return nil, errors.Join(err, fmt.Errorf("commit quarantine: %w", commitErr))
			}
		}
		return nil, err
	}
	if err := authorization.RecordAccess(ctx); err != nil {
		material.Destroy()
		return nil, err
	}
	if err := authorization.Commit(ctx); err != nil {
		material.Destroy()
		return nil, fmt.Errorf("commit administrative authorization: %w", err)
	}
	return material, nil
}

// ReauthorizeAdministrative rechecks an administrative request without
// decrypting material. Callers use it immediately before using returned
// material, for example before signing a WSAA ticket.
func (s *Service) ReauthorizeAdministrative(ctx context.Context, req CredentialUnlockRequest) error {
	if s == nil || s.admin == nil {
		return fmt.Errorf("unlock service is not configured")
	}
	if err := req.validate(); err != nil {
		return err
	}
	if s.keys == nil || s.keys.Environment() != req.CryptoEnvironment {
		return ErrEnvironmentMismatch
	}
	return s.admin.Reauthorize(ctx, req.administrative())
}

func sameUUID(a, b string) bool {
	left, err := keyring.ParseUUID(a)
	if err != nil {
		return false
	}
	right, err := keyring.ParseUUID(b)
	if err != nil {
		return false
	}
	return bytes.Equal(left[:], right[:])
}

func usableWrapperState(state string) bool {
	switch state {
	case "active", "superseded", "archived":
		return true
	default:
		return false
	}
}

// quarantineVersion writes the quarantine on the supplied store. It reports
// true when the update was written, so a transactional caller can commit it.
func (s *Service) quarantineVersion(ctx context.Context, store Store, admitted Admitted, cause error) (bool, error) {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := store.QuarantineVersion(qctx, admitted.CredentialID, admitted.CredentialVersion); err != nil {
		return false, errors.Join(cause, ErrQuarantineFailed)
	}
	return true, cause
}

func (s *Service) quarantineWrapper(ctx context.Context, store Store, wrapperID int64, cause error) (bool, error) {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := store.QuarantineWrapper(qctx, wrapperID); err != nil {
		return false, errors.Join(cause, ErrQuarantineFailed)
	}
	return true, cause
}
