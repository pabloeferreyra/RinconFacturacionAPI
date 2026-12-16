package credentialstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
)

const (
	// MaxEnvelopeSize mirrors credential.MaxEnvelopeSize without importing the
	// credential package into the storage layer.
	MaxEnvelopeSize = 64 << 10
	// MinCiphertext is one plaintext byte plus the 16-byte GCM tag.
	MinCiphertext = 1 + keyring.TagSize
	// MaxCiphertext is the maximum envelope plus the 16-byte GCM tag.
	MaxCiphertext = MaxEnvelopeSize + keyring.TagSize
)

// ContentKey is the exact credential version admitted by the lease.
type ContentKey struct {
	CredentialID      string
	CredentialVersion int64
	DEKVersion        int64
	CryptoEnvironment string
}

// Content is the encrypted credential version and its immutable identity.
type Content struct {
	TenantID          string
	CredentialID      string
	CredentialVersion int64
	DEKVersion        int64
	CryptoEnvironment string
	DEKEnvironment    string
	Ciphertext        []byte
	Nonce             []byte
	ContextSchema     int
	Context           []byte
	State             string
}

// WrapperKey is the complete identity of the only wrapper the lease may use.
type WrapperKey struct {
	CredentialID      string
	DEKVersion        int64
	MKVersion         int64
	CryptoEnvironment string
}

// Wrapper is one exact DEK wrapper.
type Wrapper struct {
	ID                int64
	CredentialID      string
	DEKVersion        int64
	MKVersion         int64
	CryptoEnvironment string
	WrappedDEK        []byte
	Nonce             []byte
	ContextSchema     int
	Context           []byte
	Salt              []byte
	State             string
}

// queryer is the subset of pgxpool.Pool and pgx.Tx used by the repository.
// The transactional constructor lets a caller keep the credential reads and
// quarantines inside an already open transaction.
type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

type Repository struct {
	db queryer
}

func New(pool *pgxpool.Pool) *Repository {
	return &Repository{db: pool}
}

// NewTx returns a repository bound to one transaction. Every method runs on the
// transaction connection; no extra pool connection is acquired.
func NewTx(tx pgx.Tx) *Repository {
	return &Repository{db: tx}
}

// ReadContent reads the admitted version by its exact identity. It never uses
// fiscal_credential.current_version and never filters by fiscal_credential.state.
func (r *Repository) ReadContent(ctx context.Context, key ContentKey) (Content, error) {
	if r == nil || r.db == nil {
		return Content{}, ErrCredentialUnavailable
	}
	var content Content
	err := r.db.QueryRow(ctx, `SELECT cv.credential_id::text, cv.version, cv.dek_version,
		cv.ciphertext, cv.nonce, cv.ctx_schema, cv.ctx_bytes, cv.state,
		c.tenant_id::text, c.crypto_environment, dk.crypto_environment
		FROM credential_version cv
		JOIN fiscal_credential c ON c.id = cv.credential_id
		JOIN credential_dek dk
		  ON dk.credential_id = cv.credential_id AND dk.dek_version = cv.dek_version
		WHERE cv.credential_id = $1::uuid AND cv.version = $2
		  AND c.crypto_environment = $3 AND dk.crypto_environment = $3`,
		key.CredentialID, key.CredentialVersion, key.CryptoEnvironment).Scan(
		&content.CredentialID, &content.CredentialVersion, &content.DEKVersion,
		&content.Ciphertext, &content.Nonce, &content.ContextSchema, &content.Context,
		&content.State, &content.TenantID, &content.CryptoEnvironment, &content.DEKEnvironment)
	if errors.Is(err, pgx.ErrNoRows) {
		return Content{}, ErrCredentialUnavailable
	}
	if err != nil {
		return Content{}, fmt.Errorf("read credential content: %w", err)
	}
	if err := validateContent(key, content); err != nil {
		return Content{}, err
	}
	return content, nil
}

func validateContent(key ContentKey, content Content) error {
	if content.CredentialID != key.CredentialID ||
		content.CredentialVersion != key.CredentialVersion ||
		content.DEKVersion != key.DEKVersion ||
		content.CryptoEnvironment != key.CryptoEnvironment ||
		content.DEKEnvironment != key.CryptoEnvironment {
		return ErrMaterialMismatch
	}
	if content.ContextSchema != int(keyring.ContextSchema) {
		return ErrMaterialMismatch
	}
	if len(content.Nonce) != keyring.NonceSize {
		return ErrMaterialMismatch
	}
	if len(content.Ciphertext) < MinCiphertext || len(content.Ciphertext) > MaxCiphertext {
		return ErrMaterialMismatch
	}
	if content.State != "available" && content.State != "quarantined" {
		return ErrMaterialMismatch
	}
	if _, err := keyring.ParseUUID(content.TenantID); err != nil {
		return ErrMaterialMismatch
	}
	return nil
}

// ReadWrapper reads exactly one wrapper by credential, DEK, MK and environment.
// It does not search for an alternative state or an alternative MK.
func (r *Repository) ReadWrapper(ctx context.Context, key WrapperKey) (Wrapper, error) {
	if r == nil || r.db == nil {
		return Wrapper{}, ErrWrapperUnavailable
	}
	var wrapper Wrapper
	err := r.db.QueryRow(ctx, `SELECT id, credential_id::text, dek_version, mk_version,
		crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state
		FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2
		  AND mk_version = $3 AND crypto_environment = $4`,
		key.CredentialID, key.DEKVersion, key.MKVersion, key.CryptoEnvironment).Scan(
		&wrapper.ID, &wrapper.CredentialID, &wrapper.DEKVersion, &wrapper.MKVersion,
		&wrapper.CryptoEnvironment, &wrapper.WrappedDEK, &wrapper.Nonce,
		&wrapper.ContextSchema, &wrapper.Context, &wrapper.Salt, &wrapper.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return Wrapper{}, ErrWrapperUnavailable
	}
	if err != nil {
		return Wrapper{}, fmt.Errorf("read DEK wrapper: %w", err)
	}
	if wrapper.CredentialID != key.CredentialID ||
		wrapper.DEKVersion != key.DEKVersion ||
		wrapper.MKVersion != key.MKVersion ||
		wrapper.CryptoEnvironment != key.CryptoEnvironment {
		return Wrapper{}, ErrMaterialMismatch
	}
	if wrapper.ContextSchema != int(keyring.ContextSchema) || len(wrapper.Nonce) != keyring.NonceSize {
		return Wrapper{}, ErrMaterialMismatch
	}
	if wrapper.State == "purged" {
		return wrapper, ErrWrapperUnavailable
	}
	if len(wrapper.Salt) == 0 {
		return Wrapper{}, ErrWrapperSaltMissing
	}
	if len(wrapper.Salt) != keyring.SaltSize {
		return Wrapper{}, ErrWrapperSaltInvalid
	}
	if len(wrapper.WrappedDEK) != keyring.KeySize+keyring.TagSize || len(wrapper.Context) == 0 {
		return Wrapper{}, ErrMaterialMismatch
	}
	return wrapper, nil
}

// WrapperState reads the current state of the exact wrapper. It is used again
// before delivering plaintext.
func (r *Repository) WrapperState(ctx context.Context, key WrapperKey) (string, error) {
	if r == nil || r.db == nil {
		return "", ErrWrapperUnavailable
	}
	var state string
	err := r.db.QueryRow(ctx, `SELECT state FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2
		  AND mk_version = $3 AND crypto_environment = $4`,
		key.CredentialID, key.DEKVersion, key.MKVersion, key.CryptoEnvironment).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrWrapperUnavailable
	}
	if err != nil {
		return "", fmt.Errorf("read DEK wrapper state: %w", err)
	}
	return state, nil
}

// ContentState reads the current state of the exact credential version again
// before plaintext is delivered.
func (r *Repository) ContentState(ctx context.Context, key ContentKey) (string, error) {
	if r == nil || r.db == nil {
		return "", ErrCredentialUnavailable
	}
	var state string
	err := r.db.QueryRow(ctx, `SELECT cv.state FROM credential_version cv
		JOIN fiscal_credential c ON c.id = cv.credential_id
		WHERE cv.credential_id = $1::uuid AND cv.version = $2
		  AND c.crypto_environment = $3`,
		key.CredentialID, key.CredentialVersion, key.CryptoEnvironment).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrCredentialUnavailable
	}
	if err != nil {
		return "", fmt.Errorf("read credential state: %w", err)
	}
	return state, nil
}

// QuarantineVersion marks the admitted credential version as quarantined.
func (r *Repository) QuarantineVersion(ctx context.Context, credentialID string, version int64) error {
	if r == nil || r.db == nil {
		return ErrQuarantineFailed
	}
	_, err := r.db.Exec(ctx, `UPDATE credential_version
		SET state = 'quarantined', state_changed_at = clock_timestamp()
		WHERE credential_id = $1::uuid AND version = $2 AND state = 'available'`,
		credentialID, version)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantineFailed, err)
	}
	return nil
}

// QuarantineWrapper marks the exact wrapper as quarantined. Purged wrappers are
// never restored or changed.
func (r *Repository) QuarantineWrapper(ctx context.Context, wrapperID int64) error {
	if r == nil || r.db == nil {
		return ErrQuarantineFailed
	}
	_, err := r.db.Exec(ctx, `UPDATE dek_wrapper
		SET state = 'quarantined', updated_at = clock_timestamp()
		WHERE id = $1 AND state IN ('active', 'superseded', 'archived')`, wrapperID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantineFailed, err)
	}
	return nil
}
