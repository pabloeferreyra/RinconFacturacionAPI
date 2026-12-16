package unlock

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credentialstore"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
)

// singleConnectionPool opens a second pool on the test schema with one
// connection. A deadlock here means the unlock acquired more than one
// connection.
func singleConnectionPool(t *testing.T, it unlockIntegration) *pgxpool.Pool {
	t.Helper()
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = it.schema
	config.MaxConns = 1
	config.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func auditCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_audit_event
		WHERE event_type = 'fiscal_credential_accessed'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func credentialVersionState(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM credential_version
		WHERE credential_id = $1::uuid AND version = 1`, testCredential).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestPostgresAdministrativeUnlockSingleConnection(t *testing.T) {
	it := setupUnlockIntegration(t)
	pool := singleConnectionPool(t, it)
	ctx, cancel := context.WithTimeout(it.ctx, 30*time.Second)
	defer cancel()

	material, err := New(pool, it.provider).UnlockCredential(ctx, administrativeRequest())
	if err != nil {
		t.Fatalf("administrative unlock with MaxConns=1: %v", err)
	}
	material.Destroy()

	if got := auditCount(t, ctx, pool); got != 1 {
		t.Fatalf("access audit events = %d, want 1", got)
	}
	stats := pool.Stat()
	if stats.TotalConns() != 1 {
		t.Fatalf("pool opened %d connections, want 1", stats.TotalConns())
	}
	if stats.AcquiredConns() != 0 {
		t.Fatalf("pool still holds %d connections", stats.AcquiredConns())
	}
}

// wrongKeyProvider loads a valid MK that is not the key that wrapped the DEK,
// so unwrapping fails authentication without touching immutable rows.
func wrongKeyProvider(t *testing.T) *keyring.Provider {
	t.Helper()
	dir := t.TempDir()
	secret := hex.EncodeToString(bytes.Repeat([]byte{0x42}, keyring.KeySize)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, keyring.SecretName(testEnvironment, 1)),
		[]byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.Load(keyring.Config{
		Directory: dir, Environment: testEnvironment, Versions: []uint32{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	return provider
}

func TestPostgresAdministrativeUnlockQuarantineSingleConnection(t *testing.T) {
	it := setupUnlockIntegration(t)
	pool := singleConnectionPool(t, it)
	ctx, cancel := context.WithTimeout(it.ctx, 30*time.Second)
	defer cancel()

	if _, err := New(pool, wrongKeyProvider(t)).UnlockCredential(ctx, administrativeRequest()); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("error = %v", err)
	}
	var wrapperState string
	if err := pool.QueryRow(ctx, `SELECT state FROM dek_wrapper
		WHERE credential_id = $1::uuid AND mk_version = 1`, testCredential).Scan(&wrapperState); err != nil {
		t.Fatal(err)
	}
	if wrapperState != "quarantined" {
		t.Fatalf("wrapper state = %q, want quarantined", wrapperState)
	}
	if got := credentialVersionState(t, ctx, pool); got != "available" {
		t.Fatalf("credential version state = %q, want available", got)
	}
	if got := auditCount(t, ctx, pool); got != 0 {
		t.Fatalf("access audit events after failed decryption = %d, want 0", got)
	}
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("pool still holds %d connections", got)
	}
}

// failingStore fails the first read, after the administrative transaction has
// already taken its locks.
type failingStore struct {
	Store
}

func (s failingStore) ReadContent(context.Context, credentialstore.ContentKey) (credentialstore.Content, error) {
	return credentialstore.Content{}, errors.New("read failed")
}

// failingAuthorization keeps the real transaction and locks but returns a store
// whose read fails.
type failingAuthorization struct {
	AdministrativeAuthorization
}

func (a failingAuthorization) Store() Store {
	return failingStore{a.AdministrativeAuthorization.Store()}
}

// failingAdminGuard delegates authorization to the real guard and only swaps
// the store handed to the unlock.
type failingAdminGuard struct {
	AdministrativeGuard
}

func (g failingAdminGuard) Authorize(ctx context.Context, request AdministrativeRequest) (AdministrativeAuthorization, error) {
	authorization, err := g.AdministrativeGuard.Authorize(ctx, request)
	if err != nil {
		return nil, err
	}
	return failingAuthorization{authorization}, nil
}

func TestPostgresAdministrativeUnlockReadFailureRollsBack(t *testing.T) {
	it := setupUnlockIntegration(t)
	pool := singleConnectionPool(t, it)
	ctx, cancel := context.WithTimeout(it.ctx, 30*time.Second)
	defer cancel()

	service := NewWithAdministrative(
		credentialstore.New(pool),
		&fakeGuard{},
		failingAdminGuard{NewAdministrativeGuardService(pool)},
		it.provider,
	)
	if _, err := service.UnlockCredential(ctx, administrativeRequest()); err == nil {
		t.Fatal("read failure was accepted")
	}
	if got := auditCount(t, ctx, pool); got != 0 {
		t.Fatalf("access audit events after read failure = %d, want 0", got)
	}
	if got := credentialVersionState(t, ctx, pool); got != "available" {
		t.Fatalf("credential version state = %q, want available", got)
	}
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("pool still holds %d connections", got)
	}
}

func TestPostgresAdministrativeUnlockAuditFailureRollsBack(t *testing.T) {
	it := setupUnlockIntegration(t)
	pool := singleConnectionPool(t, it)
	ctx, cancel := context.WithTimeout(it.ctx, 30*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `ALTER TABLE api_audit_event
		ADD CONSTRAINT test_reject_credential_access
		CHECK (event_type <> 'fiscal_credential_accessed')`); err != nil {
		t.Fatal(err)
	}

	if _, err := New(pool, it.provider).UnlockCredential(ctx, administrativeRequest()); err == nil {
		t.Fatal("audit failure was accepted")
	}
	if got := auditCount(t, ctx, pool); got != 0 {
		t.Fatalf("access audit events after audit failure = %d, want 0", got)
	}
	if got := credentialVersionState(t, ctx, pool); got != "available" {
		t.Fatalf("credential version state = %q, want available", got)
	}
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("pool still holds %d connections", got)
	}
}
