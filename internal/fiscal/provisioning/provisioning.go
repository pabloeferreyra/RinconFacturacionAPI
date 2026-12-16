// Package provisioning imports one initial ARCA fiscal credential. It decrypts
// nothing: it validates the approved plaintext envelope, encrypts it with a new
// DEK and the active MK, and persists credential, DEK, version and wrapper in a
// single transaction.
package provisioning

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/management"
)

var (
	ErrInvalidInput       = errors.New("invalid credential import request")
	ErrTenantNotFound     = errors.New("tenant not found")
	ErrTenantDisabled     = errors.New("tenant is disabled")
	ErrOperatorNotFound   = errors.New("operator not found")
	ErrOperatorDisabled   = errors.New("operator is disabled")
	ErrAlreadyExists      = errors.New("credential already exists for this tenant and ARCA environment")
	ErrMKUnavailable      = errors.New("active master key is unavailable")
	ErrEnvironmentMissing = errors.New("crypto environment is not configured")
	ErrPersistence        = errors.New("credential persistence failed")
	ErrEncryption         = errors.New("credential encryption failed")
	ErrInvalidARCAEnv     = errors.New("invalid ARCA environment")
)

// Request identifies the target tenant, ARCA environment, administrator and the
// approved plaintext envelope read from a local file.
type Request struct {
	TenantID        string
	ARCAEnvironment string
	ExpectedCUIT    string
	OperatorID      string
	Envelope        []byte
}

// Result identifies the imported credential. It contains no secret material.
type Result struct {
	CredentialID      string
	TenantID          string
	IssuerCUIT        string
	ARCAEnvironment   wsaa.ARCAEnvironment
	CryptoEnvironment string
	CredentialVersion int64
	DEKVersion        int64
	MKVersion         int64
}

// Tenant is the locked tenant row used for identity checks.
type Tenant struct {
	ID    string
	CUIT  string
	State string
}

// Record is the complete encrypted credential to persist. It is built only
// after every validation and encryption step succeeds.
type Record struct {
	CredentialID      string
	TenantID          string
	ARCAEnvironment   string
	CryptoEnvironment string
	MKVersion         int64
	DEKVersion        int64
	CredentialVersion int64
	ContentContext    []byte
	ContentNonce      []byte
	Ciphertext        []byte
	WrapContext       []byte
	WrapNonce         []byte
	WrappedDEK        []byte
	Salt              []byte
}

// Store isolates the approved SQL from the ingestion flow. It never receives
// plaintext or DEK material.
type Store interface {
	LockOperator(ctx context.Context, tx pgx.Tx, operatorID string) (string, error)
	LockTenant(ctx context.Context, tx pgx.Tx, tenantID string) (Tenant, error)
	FindExisting(ctx context.Context, tx pgx.Tx, tenantID, arcaEnvironment string) (string, bool, error)
	LockActiveMK(ctx context.Context, tx pgx.Tx, cryptoEnvironment string) (int64, error)
	Insert(ctx context.Context, tx pgx.Tx, record Record) error
}

// Audit is the existing management audit repository.
type Audit interface {
	Insert(ctx context.Context, tx pgx.Tx, event management.AuditEvent) error
}

// Keys is the approved keyring provider.
type Keys interface {
	WithKey(uint32, func([]byte) error) error
	Environment() string
}

type Service struct {
	pool    *pgxpool.Pool
	keys    Keys
	store   Store
	audit   Audit
	random  io.Reader
	now     func() time.Time
	newUUID func() (string, error)
}

func New(pool *pgxpool.Pool, keys Keys) *Service {
	return &Service{
		pool:    pool,
		keys:    keys,
		store:   NewRepository(),
		audit:   management.NewAuditRepository(),
		random:  rand.Reader,
		now:     time.Now,
		newUUID: newUUID,
	}
}

// NewWith wires explicit dependencies for tests and administrative callers.
func NewWith(pool *pgxpool.Pool, keys Keys, store Store, audit Audit) *Service {
	service := New(pool, keys)
	service.store = store
	service.audit = audit
	return service
}

// Provision validates the envelope, encrypts it and persists it atomically.
func (s *Service) Provision(ctx context.Context, request Request) (Result, error) {
	if s == nil || s.keys == nil || s.store == nil || s.audit == nil {
		return Result{}, fmt.Errorf("%w: service is not configured", ErrInvalidInput)
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if _, err := keyring.ParseUUID(tenantID); err != nil {
		return Result{}, fmt.Errorf("%w: tenant id", ErrInvalidInput)
	}
	if _, err := keyring.ParseUUID(strings.TrimSpace(request.OperatorID)); err != nil {
		return Result{}, fmt.Errorf("%w: operator id", ErrInvalidInput)
	}
	environment, err := ParseARCAEnvironment(request.ARCAEnvironment)
	if err != nil {
		return Result{}, err
	}
	cryptoEnvironment := s.keys.Environment()
	if err := keyring.ValidateEnvironment(cryptoEnvironment); err != nil {
		return Result{}, ErrEnvironmentMissing
	}
	expectedCUIT := strings.TrimSpace(request.ExpectedCUIT)
	if expectedCUIT != "" && !validCUIT(expectedCUIT) {
		return Result{}, fmt.Errorf("%w: expected CUIT", ErrInvalidInput)
	}
	if len(request.Envelope) == 0 || len(request.Envelope) > credential.MaxEnvelopeSize {
		return Result{}, fmt.Errorf("%w: envelope", ErrInvalidInput)
	}

	credentialID, err := s.newUUID()
	if err != nil {
		return Result{}, fmt.Errorf("%w: generate credential id", ErrPersistence)
	}
	now := s.now().UTC()

	var result Result
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operatorState, err := s.store.LockOperator(ctx, tx, strings.TrimSpace(request.OperatorID))
		if err != nil {
			return err
		}
		if operatorState != "active" {
			return ErrOperatorDisabled
		}
		tenant, err := s.store.LockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if tenant.State != "active" {
			return ErrTenantDisabled
		}
		issuerCUIT := expectedCUIT
		if issuerCUIT == "" {
			issuerCUIT = tenant.CUIT
		}
		if issuerCUIT != tenant.CUIT {
			return fmt.Errorf("%w: expected CUIT does not match the tenant", ErrInvalidInput)
		}
		material, err := credential.Decode(request.Envelope, credential.Expected{IssuerCUIT: issuerCUIT}, credential.Options{Now: s.now})
		if err != nil {
			return err
		}
		defer material.Destroy()
		if material.Certificate() == nil {
			return fmt.Errorf("%w: certificate", ErrInvalidInput)
		}
		if _, exists, err := s.store.FindExisting(ctx, tx, tenantID, string(environment)); err != nil {
			return err
		} else if exists {
			return ErrAlreadyExists
		}
		mkVersion, err := s.store.LockActiveMK(ctx, tx, cryptoEnvironment)
		if err != nil {
			return err
		}

		plaintext, err := material.Encode()
		if err != nil {
			return err
		}
		defer keyring.Zero(plaintext)

		record, err := s.encrypt(plaintext, encryptInput{
			CredentialID:      credentialID,
			TenantID:          tenantID,
			ARCAEnvironment:   string(environment),
			CryptoEnvironment: cryptoEnvironment,
			MKVersion:         mkVersion,
		})
		if err != nil {
			return err
		}
		if err := s.store.Insert(ctx, tx, record); err != nil {
			return fmt.Errorf("%w: %v", ErrPersistence, err)
		}

		credentialIDCopy := credentialID
		tenantIDCopy := tenantID
		environmentCopy := string(environment)
		if err := s.audit.Insert(ctx, tx, management.AuditEvent{
			EventType:          "fiscal_credential_imported",
			OccurredAt:         now,
			ActorType:          "operator",
			ActorID:            strings.TrimSpace(request.OperatorID),
			TenantID:           &tenantIDCopy,
			FiscalCredentialID: &credentialIDCopy,
			ARCAEnvironment:    &environmentCopy,
			Result:             "success",
		}); err != nil {
			return errors.Join(management.ErrAudit, err)
		}

		result = Result{
			CredentialID:      credentialID,
			TenantID:          tenantID,
			IssuerCUIT:        tenant.CUIT,
			ARCAEnvironment:   environment,
			CryptoEnvironment: cryptoEnvironment,
			CredentialVersion: 1,
			DEKVersion:        1,
			MKVersion:         mkVersion,
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// ParseARCAEnvironment accepts the approved interface names and the existing
// project values. Homologation maps to sandbox; production maps to production.
func ParseARCAEnvironment(value string) (wsaa.ARCAEnvironment, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "homologacion", "homologación", "sandbox":
		return wsaa.ARCAEnvironmentSandbox, nil
	case "produccion", "producción", "production":
		return wsaa.ARCAEnvironmentProduction, nil
	default:
		return "", ErrInvalidARCAEnv
	}
}

type encryptInput struct {
	CredentialID      string
	TenantID          string
	ARCAEnvironment   string
	CryptoEnvironment string
	MKVersion         int64
}

func (s *Service) encrypt(plaintext []byte, input encryptInput) (Record, error) {
	if input.MKVersion < 1 || input.MKVersion > int64(keyring.MaxVersion) {
		return Record{}, fmt.Errorf("%w: MK version", ErrEncryption)
	}
	dek := make([]byte, keyring.KeySize)
	defer keyring.Zero(dek)
	if _, err := io.ReadFull(s.random, dek); err != nil {
		return Record{}, fmt.Errorf("%w: DEK generation", ErrEncryption)
	}
	salt := make([]byte, keyring.SaltSize)
	defer keyring.Zero(salt)
	if _, err := io.ReadFull(s.random, salt); err != nil {
		return Record{}, fmt.Errorf("%w: salt generation", ErrEncryption)
	}
	saltValue := append([]byte(nil), salt...)
	contentContext, err := keyring.CredentialContentContext(
		input.CryptoEnvironment, input.CredentialID, 1)
	if err != nil {
		return Record{}, fmt.Errorf("%w: content context", ErrEncryption)
	}
	contentNonce := make([]byte, keyring.NonceSize)
	if _, err := io.ReadFull(s.random, contentNonce); err != nil {
		return Record{}, fmt.Errorf("%w: content nonce", ErrEncryption)
	}
	contentAAD, err := keyring.AAD(contentContext, input.TenantID)
	if err != nil {
		return Record{}, fmt.Errorf("%w: content AAD", ErrEncryption)
	}
	ciphertext, err := keyring.Seal(dek, contentNonce, plaintext, contentAAD)
	if err != nil {
		return Record{}, fmt.Errorf("%w: content", ErrEncryption)
	}

	wrapContext, err := keyring.DEKWrapContext(
		input.CryptoEnvironment, input.CredentialID, 1, uint32(input.MKVersion))
	if err != nil {
		return Record{}, fmt.Errorf("%w: wrapper context", ErrEncryption)
	}
	wrapNonce := make([]byte, keyring.NonceSize)
	if _, err := io.ReadFull(s.random, wrapNonce); err != nil {
		return Record{}, fmt.Errorf("%w: wrapper nonce", ErrEncryption)
	}
	wrapAAD, err := keyring.AAD(wrapContext, input.TenantID)
	if err != nil {
		return Record{}, fmt.Errorf("%w: wrapper AAD", ErrEncryption)
	}
	kekContext, err := keyring.KEKContext(input.CryptoEnvironment, uint32(input.MKVersion))
	if err != nil {
		return Record{}, fmt.Errorf("%w: KEK context", ErrEncryption)
	}
	var wrapped []byte
	err = s.keys.WithKey(uint32(input.MKVersion), func(mk []byte) error {
		kek, err := keyring.DeriveKEK(mk, salt, kekContext)
		if err != nil {
			return fmt.Errorf("%w: derive KEK", ErrEncryption)
		}
		defer keyring.Zero(kek)
		wrapped, err = keyring.Seal(kek, wrapNonce, dek, wrapAAD)
		if err != nil {
			return fmt.Errorf("%w: wrap DEK", ErrEncryption)
		}
		return nil
	})
	if err != nil {
		return Record{}, err
	}

	return Record{
		CredentialID:      input.CredentialID,
		TenantID:          input.TenantID,
		ARCAEnvironment:   input.ARCAEnvironment,
		CryptoEnvironment: input.CryptoEnvironment,
		MKVersion:         input.MKVersion,
		DEKVersion:        1,
		CredentialVersion: 1,
		ContentContext:    contentContext,
		ContentNonce:      contentNonce,
		Ciphertext:        ciphertext,
		WrapContext:       wrapContext,
		WrapNonce:         wrapNonce,
		WrappedDEK:        wrapped,
		Salt:              saltValue,
	}, nil
}

func (s *Service) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	if s.pool == nil {
		return fmt.Errorf("%w: PostgreSQL is not configured", ErrPersistence)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin transaction", ErrPersistence)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit", ErrPersistence)
	}
	return nil
}

func validCUIT(value string) bool {
	if len(value) != 11 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
