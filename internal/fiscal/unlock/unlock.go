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
	keys  Keys
}

func New(pool *pgxpool.Pool, keys Keys) *Service {
	return &Service{
		store: credentialstore.New(pool),
		guard: issuance.NewCryptoUseGuardService(pool),
		keys:  keys,
	}
}

// NewWith wires explicit dependencies. It is used by unit tests and by callers
// that already own the repositories.
func NewWith(store Store, guard Guard, keys Keys) *Service {
	return &Service{store: store, guard: guard, keys: keys}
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
	if s == nil || s.store == nil || s.keys == nil {
		return nil, fmt.Errorf("unlock service is not configured")
	}
	if s.keys.Environment() != admitted.CryptoEnvironment {
		return nil, ErrEnvironmentMismatch
	}

	contentKey := credentialstore.ContentKey{
		CredentialID:      admitted.CredentialID,
		CredentialVersion: admitted.CredentialVersion,
		DEKVersion:        admitted.DEKVersion,
		CryptoEnvironment: admitted.CryptoEnvironment,
	}
	content, err := s.store.ReadContent(ctx, contentKey)
	if err != nil {
		return nil, err
	}
	if !sameUUID(content.TenantID, admitted.TenantID) {
		return nil, ErrTenantMismatch
	}
	if content.State == "quarantined" {
		return nil, ErrCredentialQuarantined
	}
	contentContext, err := keyring.CredentialContentContext(
		admitted.CryptoEnvironment, admitted.CredentialID, uint32(admitted.DEKVersion))
	if err != nil {
		return nil, ErrInvalidAdmitted
	}
	if !bytes.Equal(contentContext, content.Context) {
		return nil, s.quarantineVersion(ctx, admitted, ErrContextMismatch)
	}

	wrapperKey := credentialstore.WrapperKey{
		CredentialID:      admitted.CredentialID,
		DEKVersion:        admitted.DEKVersion,
		MKVersion:         admitted.MKVersion,
		CryptoEnvironment: admitted.CryptoEnvironment,
	}
	wrapper, err := s.store.ReadWrapper(ctx, wrapperKey)
	if err != nil {
		return nil, err
	}
	if !usableWrapperState(wrapper.State) {
		return nil, ErrWrapperUnavailable
	}
	wrapperContext, err := keyring.DEKWrapContext(
		admitted.CryptoEnvironment, admitted.CredentialID,
		uint32(admitted.DEKVersion), uint32(admitted.MKVersion))
	if err != nil {
		return nil, ErrInvalidAdmitted
	}
	if !bytes.Equal(wrapperContext, wrapper.Context) {
		return nil, s.quarantineWrapper(ctx, wrapper.ID, ErrContextMismatch)
	}

	// Revalidate ownership immediately before the MK is used.
	if err := s.check(ctx, admitted); err != nil {
		return nil, err
	}

	kekContext, err := keyring.KEKContext(admitted.CryptoEnvironment, uint32(admitted.MKVersion))
	if err != nil {
		return nil, ErrInvalidAdmitted
	}
	wrapAAD, err := keyring.AAD(wrapper.Context, admitted.TenantID)
	if err != nil {
		return nil, err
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
			return nil, s.quarantineWrapper(ctx, wrapper.ID, ErrAuthentication)
		}
		return nil, err
	}
	if len(dek) != keyring.KeySize {
		keyring.Zero(dek)
		return nil, ErrAuthentication
	}
	defer keyring.Zero(dek)

	// The last ownership gate runs after decryption and before plaintext leaves
	// this function.
	if err := s.check(ctx, admitted); err != nil {
		return nil, err
	}
	state, err := s.store.WrapperState(ctx, wrapperKey)
	if err != nil {
		return nil, err
	}
	if !usableWrapperState(state) {
		return nil, ErrWrapperUnavailable
	}
	contentState, err := s.store.ContentState(ctx, contentKey)
	if err != nil {
		return nil, err
	}
	if contentState == "quarantined" {
		return nil, ErrCredentialQuarantined
	}
	if contentState != "available" {
		return nil, credentialstore.ErrCredentialUnavailable
	}

	contentAAD, err := keyring.AAD(content.Context, admitted.TenantID)
	if err != nil {
		return nil, err
	}
	plaintext, err := keyring.Open(dek, content.Nonce, content.Ciphertext, contentAAD)
	if err != nil {
		if errors.Is(err, keyring.ErrAuthentication) {
			return nil, s.quarantineVersion(ctx, admitted, ErrAuthentication)
		}
		return nil, err
	}
	defer keyring.Zero(plaintext)
	if len(plaintext) == 0 || len(plaintext) > credential.MaxEnvelopeSize {
		return nil, ErrInvalidMaterial
	}
	if err := s.check(ctx, admitted); err != nil {
		return nil, err
	}

	material, err := credential.Decode(plaintext, credential.Expected{IssuerCUIT: admitted.IssuerCUIT}, credential.Options{})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMaterial, err)
	}
	return material, nil
}

// CredentialUnlockRequest identifies one persisted fiscal credential that an
// administrative command needs to decrypt without an issuance lease. It does
// not carry operation, lease or worker authority.
type CredentialUnlockRequest struct {
	TenantID          string
	CredentialID      string
	IssuerCUIT        string
	CryptoEnvironment string
	CredentialVersion int64
	DEKVersion        int64
	MKVersion         int64
}

func (r CredentialUnlockRequest) validate() error {
	if _, err := keyring.ParseUUID(r.TenantID); err != nil {
		return ErrInvalidAdmitted
	}
	if _, err := keyring.ParseUUID(r.CredentialID); err != nil {
		return ErrInvalidAdmitted
	}
	if len(r.IssuerCUIT) != 11 {
		return ErrInvalidAdmitted
	}
	for i := 0; i < len(r.IssuerCUIT); i++ {
		if r.IssuerCUIT[i] < '0' || r.IssuerCUIT[i] > '9' {
			return ErrInvalidAdmitted
		}
	}
	if err := keyring.ValidateEnvironment(r.CryptoEnvironment); err != nil {
		return ErrInvalidAdmitted
	}
	if r.CredentialVersion < 1 || r.DEKVersion < 1 || r.MKVersion < 1 {
		return ErrInvalidAdmitted
	}
	return nil
}

// UnlockCredential decrypts a persisted credential for an administrative
// command. It reuses the existing store and keyring path, but it has no
// operation or lease authority to check.
func (s *Service) UnlockCredential(ctx context.Context, req CredentialUnlockRequest) (*credential.Material, error) {
	if s == nil || s.store == nil || s.keys == nil {
		return nil, fmt.Errorf("unlock service is not configured")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	if s.keys.Environment() != req.CryptoEnvironment {
		return nil, ErrEnvironmentMismatch
	}
	admitted := Admitted{
		TenantID:          req.TenantID,
		CredentialID:      req.CredentialID,
		IssuerCUIT:        req.IssuerCUIT,
		CryptoEnvironment: req.CryptoEnvironment,
		CredentialVersion: req.CredentialVersion,
		DEKVersion:        req.DEKVersion,
		MKVersion:         req.MKVersion,
	}
	return s.unlockMaterial(ctx, admitted)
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

func (s *Service) quarantineVersion(ctx context.Context, admitted Admitted, cause error) error {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.store.QuarantineVersion(qctx, admitted.CredentialID, admitted.CredentialVersion); err != nil {
		return errors.Join(cause, ErrQuarantineFailed)
	}
	return cause
}

func (s *Service) quarantineWrapper(ctx context.Context, wrapperID int64, cause error) error {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.store.QuarantineWrapper(qctx, wrapperID); err != nil {
		return errors.Join(cause, ErrQuarantineFailed)
	}
	return cause
}
