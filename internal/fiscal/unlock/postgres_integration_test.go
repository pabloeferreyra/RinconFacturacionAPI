package unlock

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credentialstore"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

type unlockIntegration struct {
	ctx      context.Context
	pool     *pgxpool.Pool
	schema   string
	provider *keyring.Provider
	fixture  testFixture
}

func setupUnlockIntegration(t *testing.T) unlockIntegration {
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
	schema := fmt.Sprintf("unlock_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	})
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	})
	if err := migrator.Up(); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	f := buildFixture(t)
	secretDir := t.TempDir()
	secret := hex.EncodeToString(f.mk) + "\n"
	if err := os.WriteFile(secretDir+"/"+keyring.SecretName(testEnvironment, 1), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.Load(keyring.Config{
		Directory: secretDir, Environment: testEnvironment, Versions: []uint32{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)

	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	mustExec(`INSERT INTO tenant (id, cuit) VALUES ($1::uuid, '20123456789')`, testTenant)
	mustExec(`INSERT INTO operator (id, username, password_hash, role, state)
		VALUES ($1::uuid, 'sync-operator', 'hash', 'admin', 'active')`, testOperator)
	mustExec(`INSERT INTO application (id, tenant_id, name, state)
		VALUES ('77777777-7777-4777-8777-777777777777', $1::uuid, 'app', 'active')`, testTenant)
	mustExec(`INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ($1::uuid, $2::uuid, 'sandbox', $3, 'disabled')`,
		testCredential, testTenant, testEnvironment)
	mustExec(`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ($1::uuid, 1, $2)`, testCredential, testEnvironment)
	mustExec(`INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, 1, 1, $2, $3, 1, $4, 'available')`,
		testCredential, f.contentCipher, f.contentNonce, f.contentContext)
	mustExec(`UPDATE fiscal_credential SET state = 'active', current_version = 1
		WHERE id = $1::uuid`, testCredential)
	mustExec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, 1, 'active', 5)`, testEnvironment)
	mustExec(`INSERT INTO worker_instance
		(id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ($1::uuid, 'worker-1', $2::uuid, 'task', 'node', now())`, testWorker, testEpoch)
	mustExec(`INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
		 state, granted_at)
		VALUES ($1::uuid, 'worker-1', $2::uuid, $3, 1, 'active', now())`,
		testWorker, testEpoch, testEnvironment)
	mustExec(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ($1::uuid, 1, 1, $2, $3, $4, 1, $5, $6, 'active')`,
		testCredential, testEnvironment, f.wrappedDEK, f.wrapNonce, f.wrapperContext, f.salt)
	mustExec(`INSERT INTO invoice_operation
		(id, tenant_id, application_id, fiscal_credential_id, arca_environment,
		 idempotency_key, request_hash, request_payload, cbte_type, pos_number,
		 issue_date, state, fence_generation)
		VALUES ($1::uuid, $2::uuid, '77777777-7777-4777-8777-777777777777'::uuid,
			$3::uuid, 'sandbox', 'unlock-key', $4, '{"amount": 1}'::jsonb, 1, 1,
			current_date, 'pending', 0)`,
		testOperation, testTenant, testCredential, bytes.Repeat([]byte{0xaa}, 32))
	mustExec(`INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, operation_fence_generation,
		 started_at, heartbeat_at, state)
		VALUES ($1::uuid, $2, 1, $3::uuid, $4::uuid, 'worker-1', $5::uuid,
			5::numeric, 1, now(), now(), 'open')`,
		testLease, testEnvironment, testOperation, testWorker, testEpoch)
	mustExec(`UPDATE invoice_operation SET state = 'processing', fence_generation = 1,
		processing_lease_id = $1::uuid, processing_fence_generation = 1
		WHERE id = $2::uuid`, testLease, testOperation)
	mustExec(`INSERT INTO issuance_attempt
		(id, operation_id, attempt_number, attempt_kind, status,
		 processing_lease_id, operation_fence_generation)
		VALUES ($1::uuid, $2::uuid, 1, 'issuance', 'started', $3::uuid, 1)`,
		testAttempt, testOperation, testLease)

	return unlockIntegration{ctx: ctx, pool: pool, schema: schema, provider: provider, fixture: f}
}

func TestPostgresUnlockLifecycle(t *testing.T) {
	it := setupUnlockIntegration(t)
	service := New(it.pool, it.provider)

	material, err := service.Unlock(it.ctx, admitted())
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if material.Certificate() == nil {
		t.Fatal("missing certificate")
	}
	material.Destroy()

	// A later credential disable and a new current version do not change the
	// admitted version.
	if _, err := it.pool.Exec(it.ctx, `INSERT INTO credential_dek
		(credential_id, dek_version, crypto_environment) VALUES ($1::uuid, 2, $2)`,
		testCredential, testEnvironment); err != nil {
		t.Fatal(err)
	}
	if _, err := it.pool.Exec(it.ctx, `INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, 2, 2, decode(repeat('00', 16), 'hex'),
			decode(repeat('09', 12), 'hex'), 1, '\x01', 'available')`, testCredential); err != nil {
		t.Fatal(err)
	}
	if _, err := it.pool.Exec(it.ctx, `UPDATE fiscal_credential
		SET state = 'disabled', current_version = 2 WHERE id = $1::uuid`, testCredential); err != nil {
		t.Fatal(err)
	}
	material, err = service.Unlock(it.ctx, admitted())
	if err != nil {
		t.Fatalf("unlock after disable/current version change: %v", err)
	}
	material.Destroy()

	if _, err := it.pool.Exec(it.ctx, `UPDATE credential_version SET state = 'quarantined'
		WHERE credential_id = $1::uuid AND version = 1`, testCredential); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Unlock(it.ctx, admitted()); !errors.Is(err, ErrCredentialQuarantined) {
		t.Fatalf("quarantined version error = %v", err)
	}
	if _, err := it.pool.Exec(it.ctx, `UPDATE credential_version SET state = 'available'
		WHERE credential_id = $1::uuid AND version = 1`, testCredential); err != nil {
		t.Fatal(err)
	}

	expireLease(t, it, testLease)
	if _, err := service.Unlock(it.ctx, admitted()); !errors.Is(err, issuance.ErrLeaseExpired) {
		t.Fatalf("expired lease error = %v", err)
	}
	if _, err := it.pool.Exec(it.ctx, `UPDATE mk_usage_lease
		SET heartbeat_at = now() WHERE id = $1::uuid`, testLease); err != nil {
		t.Fatal(err)
	}

	// A late result is rejected after the lease heartbeat is lost.
	expireLease(t, it, testLease)
	attempt := readUnlockAttempt(t, it)
	finished := time.Now()
	fence := int64(1)
	attempt.Status = issuance.AttemptARCAAuthorized
	attempt.FinishedAt = &finished
	leaseID := testLease
	attempt.ProcessingLeaseID = &leaseID
	attempt.OperationFenceGeneration = &fence
	tx, err := it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuance.NewAttemptRepository().UpdateResult(it.ctx, tx, attempt); !errors.Is(err, issuance.ErrInvalidLease) {
		t.Fatalf("late attempt error = %v", err)
	}
	_ = tx.Rollback(it.ctx)
	tx, err = it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuance.NewOperationRepository().FinishFenced(it.ctx, tx,
		testOperation, testLease, fence, issuance.OperationAuthorized, nil, nil); !errors.Is(err, issuance.ErrLeaseNotRecoverable) {
		t.Fatalf("late authorization error = %v", err)
	}
	_ = tx.Rollback(it.ctx)
	if _, err := it.pool.Exec(it.ctx, `UPDATE mk_usage_lease
		SET heartbeat_at = now() WHERE id = $1::uuid`, testLease); err != nil {
		t.Fatal(err)
	}

	// The exact admitted wrapper is used. A newer active wrapper does not
	// replace it, and purging the admitted wrapper fails closed.
	mk2 := bytes.Repeat([]byte{0x42}, keyring.KeySize)
	salt2 := bytes.Repeat([]byte{0x52}, keyring.SaltSize)
	nonce2 := bytes.Repeat([]byte{0x72}, keyring.NonceSize)
	kekContext2, _ := keyring.KEKContext(testEnvironment, 2)
	kek2, err := keyring.DeriveKEK(mk2, salt2, kekContext2)
	if err != nil {
		t.Fatal(err)
	}
	wrapperContext2, _ := keyring.DEKWrapContext(testEnvironment, testCredential, 1, 2)
	aad2, _ := keyring.AAD(wrapperContext2, testTenant)
	wrapped2, err := keyring.Seal(kek2, nonce2, it.fixture.dek, aad2)
	if err != nil {
		t.Fatal(err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := it.pool.Exec(it.ctx, query, args...); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	mustExec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, 2, 'active', 5)`, testEnvironment)
	mustExec(`INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
		 state, granted_at)
		VALUES ($1::uuid, 'worker-1', $2::uuid, $3, 2, 'active', now())`,
		testWorker, testEpoch, testEnvironment)
	// Only one wrapper per credential may be active, so the admitted wrapper
	// is archived before the newer active wrapper is added.
	mustExec(`UPDATE dek_wrapper SET state = 'archived'
		WHERE credential_id = $1::uuid AND mk_version = 1`, testCredential)
	mustExec(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ($1::uuid, 1, 2, $2, $3, $4, 1, $5, $6, 'active')`,
		testCredential, testEnvironment, wrapped2, nonce2, wrapperContext2, salt2)
	material, err = service.Unlock(it.ctx, admitted())
	if err != nil {
		t.Fatalf("unlock with archived admitted wrapper: %v", err)
	}
	material.Destroy()
	mustExec(`UPDATE dek_wrapper SET state = 'purged', wrapped_dek = '\x',
		purged_at = now(), purge_reason = 'test'
		WHERE credential_id = $1::uuid AND mk_version = 1`, testCredential)
	if _, err := service.Unlock(it.ctx, admitted()); !errors.Is(err, credentialstore.ErrWrapperUnavailable) &&
		!errors.Is(err, ErrWrapperUnavailable) {
		t.Fatalf("purged exact wrapper error = %v", err)
	}
}

func guardRequest() issuance.CryptoUseRequest {
	return issuance.CryptoUseRequest{
		OperationID:              testOperation,
		LeaseID:                  testLease,
		OperationFenceGeneration: 1,
		WorkerInstanceID:         testWorker,
		WorkerID:                 "worker-1",
		ProcessEpoch:             testEpoch,
		CryptoEnvironment:        testEnvironment,
		MKVersion:                1,
	}
}

// expireLease moves one lease into the past. The lease protection trigger
// rejects a decreasing heartbeat, so the test disables it for this single
// update. The row still satisfies its CHECK constraints.
func expireLease(t *testing.T, it unlockIntegration, leaseID string) {
	t.Helper()
	tx, err := it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(it.ctx) }()
	if _, err := tx.Exec(it.ctx, `ALTER TABLE mk_usage_lease DISABLE TRIGGER mk_usage_lease_protect`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(it.ctx, `UPDATE mk_usage_lease
		SET started_at = now() - interval '2 minutes', heartbeat_at = now() - interval '2 minutes'
		WHERE id = $1::uuid`, leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(it.ctx, `ALTER TABLE mk_usage_lease ENABLE TRIGGER mk_usage_lease_protect`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(it.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresCryptoGuard(t *testing.T) {
	t.Run("expired lease", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		expireLease(t, it, testLease)
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, guardRequest()); !errors.Is(err, issuance.ErrLeaseExpired) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("revoked access", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE worker_mk_access SET state = 'revoked',
			revoked_at = now() WHERE worker_instance_id = $1::uuid`, testWorker); err != nil {
			t.Fatal(err)
		}
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, guardRequest()); !errors.Is(err, issuance.ErrWorkerUnauthorized) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("worker without ownership", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `INSERT INTO worker_instance
			(id, worker_id, process_epoch, task_id, node_id, started_at)
			VALUES ('88888888-8888-4888-8888-888888888888'::uuid, 'worker-2',
				'99999999-9999-4999-8999-999999999999'::uuid, 'task', 'node', now())`); err != nil {
			t.Fatal(err)
		}
		if _, err := it.pool.Exec(it.ctx, `INSERT INTO worker_mk_access
			(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
			 state, granted_at)
			VALUES ('88888888-8888-4888-8888-888888888888'::uuid, 'worker-2',
				'99999999-9999-4999-8999-999999999999'::uuid, $1, 1, 'active', now())`,
			testEnvironment); err != nil {
			t.Fatal(err)
		}
		request := guardRequest()
		request.WorkerInstanceID = "88888888-8888-4888-8888-888888888888"
		request.WorkerID = "worker-2"
		request.ProcessEpoch = "99999999-9999-4999-8999-999999999999"
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, request); !errors.Is(err, issuance.ErrInvalidLease) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("wrong MK version", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `INSERT INTO mk_lifecycle
			(crypto_environment, mk_version, state, fence_generation)
			VALUES ($1, 2, 'active', 5)`, testEnvironment); err != nil {
			t.Fatal(err)
		}
		if _, err := it.pool.Exec(it.ctx, `INSERT INTO worker_mk_access
			(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
			 state, granted_at)
			VALUES ($1::uuid, 'worker-1', $2::uuid, $3, 2, 'active', now())`,
			testWorker, testEpoch, testEnvironment); err != nil {
			t.Fatal(err)
		}
		request := guardRequest()
		request.MKVersion = 2
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, request); !errors.Is(err, issuance.ErrInvalidLease) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("stale operation fence", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		request := guardRequest()
		request.OperationFenceGeneration = 2
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, request); !errors.Is(err, issuance.ErrStaleFencing) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("retiring MK with previous fence", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE mk_lifecycle
			SET state = 'retiring', fence_generation = 6
			WHERE crypto_environment = $1 AND mk_version = 1`, testEnvironment); err != nil {
			t.Fatal(err)
		}
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, guardRequest()); err != nil {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("retired MK", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE mk_lifecycle
			SET state = 'retired', fence_generation = 6, retired_at = now()
			WHERE crypto_environment = $1 AND mk_version = 1`, testEnvironment); err != nil {
			t.Fatal(err)
		}
		if err := issuance.NewCryptoUseGuardService(it.pool).Check(it.ctx, guardRequest()); !errors.Is(err, issuance.ErrMKUnavailable) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPostgresFinishFenced(t *testing.T) {
	it := setupUnlockIntegration(t)
	repo := issuance.NewOperationRepository()
	tx, err := it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.FinishFenced(it.ctx, tx, testOperation, testLease, 1,
		issuance.OperationAuthorized, nil, nil); err != nil {
		_ = tx.Rollback(it.ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(it.ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	var leaseID *string
	var finishedAt *time.Time
	if err := it.pool.QueryRow(it.ctx, `SELECT state, processing_lease_id::text, finished_at
		FROM invoice_operation WHERE id = $1::uuid`, testOperation).Scan(&state, &leaseID, &finishedAt); err != nil {
		t.Fatal(err)
	}
	if state != string(issuance.OperationAuthorized) || leaseID != nil || finishedAt == nil {
		t.Fatalf("state = %s, lease = %v, finished = %v", state, leaseID, finishedAt)
	}
	tx, err = it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.FinishFenced(it.ctx, tx, testOperation, testLease, 1,
		issuance.OperationAuthorized, nil, nil); !errors.Is(err, issuance.ErrLeaseNotRecoverable) {
		t.Fatalf("second finish error = %v", err)
	}
	_ = tx.Rollback(it.ctx)
}

func TestPostgresUnlockConcurrent(t *testing.T) {
	it := setupUnlockIntegration(t)
	service := New(it.pool, it.provider)
	var wait sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			material, err := service.Unlock(it.ctx, admitted())
			if err != nil {
				errs <- err
				return
			}
			material.Destroy()
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent unlock: %v", err)
	}
}

func readUnlockAttempt(t *testing.T, it unlockIntegration) issuance.Attempt {
	t.Helper()
	tx, err := it.pool.Begin(it.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(it.ctx) }()
	attempt, err := issuance.NewAttemptRepository().GetByOperationAndID(it.ctx, tx, testOperation, testAttempt)
	if err != nil {
		t.Fatal(err)
	}
	return attempt
}
