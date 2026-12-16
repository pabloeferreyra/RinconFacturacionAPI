package provisioning

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/management"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupProvisioningIntegration(t *testing.T) (context.Context, *pgxpool.Pool, func()) {
	t.Helper()
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("provisioning_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := migrator.Up(); err != nil {
		migrator.Close()
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	cleanup := func() {
		migrator.Close()
		pool.Close()
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	}
	return ctx, pool, cleanup
}

func seedProvisioningData(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	statements := []string{
		`INSERT INTO tenant(id,cuit) VALUES
			('11111111-1111-4111-8111-111111111111','20123456789'),
			('22222222-2222-4222-8222-222222222222','20222222222'),
			('33333333-3333-4333-8333-333333333333','20333333333')`,
		`INSERT INTO operator(id,username,password_hash,role,state)
			VALUES ('44444444-4444-4444-8444-444444444444','importer','hash','admin','active')`,
		`INSERT INTO mk_lifecycle(crypto_environment,mk_version,state,fence_generation)
			VALUES ('production',1,'active',1)`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
}

func loadTestKeys(t *testing.T, hexKey string) *keyring.Provider {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rf-mk-production-v1"), []byte(hexKey), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.Load(keyring.Config{
		Directory:   dir,
		Environment: "production",
		Versions:    []uint32{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	return keys
}

func envelopeForCUIT(t *testing.T, key *rsa.PrivateKey, cuit string) []byte {
	t.Helper()
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "import test", SerialNumber: "CUIT " + cuit},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return envelopeWith(t, certDER, keyDER)
}

type failingStore struct{ Store }

func (f failingStore) Insert(ctx context.Context, tx pgx.Tx, record Record) error {
	if err := f.Store.Insert(ctx, tx, record); err != nil {
		return err
	}
	return errors.New("forced persistence failure")
}

func TestPostgresProvisioning(t *testing.T) {
	ctx, pool, cleanup := setupProvisioningIntegration(t)
	defer cleanup()
	seedProvisioningData(t, ctx, pool)

	keys := loadTestKeys(t, "4242424242424242424242424242424242424242424242424242424242424242")
	wrongKeys := loadTestKeys(t, "4343434343434343434343434343434343434343434343434343434343434343")
	fixture := testFixture(t)
	envelope := envelopeFor(t, fixture)
	base := Request{
		TenantID:        "11111111-1111-4111-8111-111111111111",
		ARCAEnvironment: "homologacion",
		ExpectedCUIT:    "20123456789",
		OperatorID:      "44444444-4444-4444-8444-444444444444",
		Envelope:        envelope,
	}

	t.Run("rollback on persistence failure", func(t *testing.T) {
		req := base
		req.TenantID = "33333333-3333-4333-8333-333333333333"
		req.ExpectedCUIT = ""
		req.Envelope = envelopeForCUIT(t, fixture.key, "20333333333")
		service := NewWith(pool, keys, failingStore{NewRepository()}, management.NewAuditRepository())
		if _, err := service.Provision(ctx, req); !errors.Is(err, ErrPersistence) {
			t.Fatalf("Provision error = %v, want %v", err, ErrPersistence)
		}
		assertTenantEmpty(t, ctx, pool, req.TenantID)
	})

	t.Run("successful import", func(t *testing.T) {
		service := New(pool, keys)
		result, err := service.Provision(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		if result.ARCAEnvironment != "sandbox" || result.CryptoEnvironment != "production" {
			t.Fatalf("result environments = %s/%s", result.ARCAEnvironment, result.CryptoEnvironment)
		}
		if result.CredentialVersion != 1 || result.DEKVersion != 1 || result.MKVersion != 1 {
			t.Fatalf("result versions = %d/%d/%d", result.CredentialVersion, result.DEKVersion, result.MKVersion)
		}

		var state, arcaEnv, cryptoEnv string
		var currentVersion int64
		if err := pool.QueryRow(ctx, `SELECT state, current_version, arca_environment, crypto_environment
			FROM fiscal_credential WHERE id=$1::uuid`, result.CredentialID).Scan(
			&state, &currentVersion, &arcaEnv, &cryptoEnv); err != nil {
			t.Fatal(err)
		}
		if state != "active" || currentVersion != 1 || arcaEnv != "sandbox" || cryptoEnv != "production" {
			t.Fatalf("credential = %s/%d/%s/%s", state, currentVersion, arcaEnv, cryptoEnv)
		}

		var ciphertext, nonce []byte
		var contentContext []byte
		if err := pool.QueryRow(ctx, `SELECT ciphertext, nonce, ctx_bytes FROM credential_version
			WHERE credential_id=$1::uuid AND version=1`, result.CredentialID).Scan(
			&ciphertext, &nonce, &contentContext); err != nil {
			t.Fatal(err)
		}
		if len(nonce) != keyring.NonceSize || bytes.Equal(ciphertext, envelope) {
			t.Fatal("credential content was not encrypted")
		}
		if bytes.Contains(ciphertext, []byte("PRIVATE KEY")) || bytes.Contains(ciphertext, []byte("certificate_der")) {
			t.Fatal("ciphertext contains plaintext material")
		}

		var wrapped, salt, wrapNonce []byte
		var wrapperState string
		var mkVersion int64
		if err := pool.QueryRow(ctx, `SELECT wrapped_dek, salt, nonce, state, mk_version
			FROM dek_wrapper WHERE credential_id=$1::uuid AND dek_version=1`, result.CredentialID).Scan(
			&wrapped, &salt, &wrapNonce, &wrapperState, &mkVersion); err != nil {
			t.Fatal(err)
		}
		if len(wrapped) != keyring.KeySize+keyring.TagSize || len(salt) != keyring.SaltSize ||
			len(wrapNonce) != keyring.NonceSize || wrapperState != "active" || mkVersion != 1 {
			t.Fatal("wrapper layout is invalid")
		}

		var auditCount int
		var auditActor, auditEnv string
		var auditCredential string
		if err := pool.QueryRow(ctx, `SELECT count(*), max(actor_id::text), max(arca_environment), max(fiscal_credential_id::text)
			FROM api_audit_event WHERE event_type='fiscal_credential_imported'`).Scan(
			&auditCount, &auditActor, &auditEnv, &auditCredential); err != nil {
			t.Fatal(err)
		}
		if auditCount != 1 || auditActor != base.OperatorID || auditEnv != "sandbox" || auditCredential != result.CredentialID {
			t.Fatalf("audit = %d/%s/%s/%s", auditCount, auditActor, auditEnv, auditCredential)
		}

		unlockSvc := unlock.New(pool, keys)
		material, err := unlockSvc.UnlockCredential(ctx, unlock.CredentialUnlockRequest{
			OperatorID:        base.OperatorID,
			ARCAEnvironment:   result.ARCAEnvironment,
			TenantID:          result.TenantID,
			CredentialID:      result.CredentialID,
			IssuerCUIT:        result.IssuerCUIT,
			CryptoEnvironment: result.CryptoEnvironment,
			CredentialVersion: result.CredentialVersion,
			DEKVersion:        result.DEKVersion,
			MKVersion:         result.MKVersion,
		})
		if err != nil {
			t.Fatalf("decrypt imported credential: %v", err)
		}
		defer material.Destroy()
		certificate := material.Certificate()
		if certificate == nil || !bytes.Equal(certificate.Raw, fixture.certDER) {
			t.Fatal("decrypted certificate differs from the imported certificate")
		}
	})

	t.Run("duplicate is rejected", func(t *testing.T) {
		service := New(pool, keys)
		if _, err := service.Provision(ctx, base); !errors.Is(err, ErrAlreadyExists) {
			t.Fatalf("duplicate error = %v, want %v", err, ErrAlreadyExists)
		}
	})

	t.Run("missing active MK is rejected", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `UPDATE mk_lifecycle SET state='retiring', retired_at=now()
			WHERE crypto_environment='production' AND mk_version=1`); err != nil {
			t.Fatal(err)
		}
		req := base
		req.TenantID = "22222222-2222-4222-8222-222222222222"
		req.ExpectedCUIT = "20222222222"
		req.Envelope = envelopeForCUIT(t, fixture.key, req.ExpectedCUIT)
		service := New(pool, keys)
		if _, err := service.Provision(ctx, req); !errors.Is(err, ErrMKUnavailable) {
			t.Fatalf("missing MK error = %v, want %v", err, ErrMKUnavailable)
		}
		assertTenantEmpty(t, ctx, pool, req.TenantID)
		if _, err := pool.Exec(ctx, `UPDATE mk_lifecycle SET state='active', retired_at=NULL
			WHERE crypto_environment='production' AND mk_version=1`); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("wrong MK produces an unreadable credential", func(t *testing.T) {
		req := base
		req.TenantID = "22222222-2222-4222-8222-222222222222"
		req.ExpectedCUIT = "20222222222"
		req.Envelope = envelopeForCUIT(t, fixture.key, req.ExpectedCUIT)
		result, err := New(pool, wrongKeys).Provision(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		unlockSvc := unlock.New(pool, keys)
		if _, err := unlockSvc.UnlockCredential(ctx, unlock.CredentialUnlockRequest{
			OperatorID:        base.OperatorID,
			ARCAEnvironment:   result.ARCAEnvironment,
			TenantID:          result.TenantID,
			CredentialID:      result.CredentialID,
			IssuerCUIT:        result.IssuerCUIT,
			CryptoEnvironment: result.CryptoEnvironment,
			CredentialVersion: result.CredentialVersion,
			DEKVersion:        result.DEKVersion,
			MKVersion:         result.MKVersion,
		}); err == nil {
			t.Fatal("credential encrypted with a wrong MK was readable")
		}
	})
}

func assertTenantEmpty(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID string) {
	t.Helper()
	var credentials, deks, versions, wrappers, audits int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM fiscal_credential WHERE tenant_id=$1::uuid),
		(SELECT count(*) FROM credential_dek d JOIN fiscal_credential c ON c.id=d.credential_id WHERE c.tenant_id=$1::uuid),
		(SELECT count(*) FROM credential_version v JOIN fiscal_credential c ON c.id=v.credential_id WHERE c.tenant_id=$1::uuid),
		(SELECT count(*) FROM dek_wrapper w JOIN fiscal_credential c ON c.id=w.credential_id WHERE c.tenant_id=$1::uuid),
		(SELECT count(*) FROM api_audit_event WHERE tenant_id=$1::uuid AND event_type='fiscal_credential_imported')`,
		tenantID).Scan(&credentials, &deks, &versions, &wrappers, &audits); err != nil {
		t.Fatal(err)
	}
	if credentials != 0 || deks != 0 || versions != 0 || wrappers != 0 || audits != 0 {
		t.Fatalf("partial rows remain: %d/%d/%d/%d/%d", credentials, deks, versions, wrappers, audits)
	}
}
