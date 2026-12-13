package issuance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupIssuanceRepositoryIntegration(t *testing.T) (context.Context, *pgxpool.Pool) {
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
	schema := fmt.Sprintf("issuance_repository_test_%d", time.Now().UnixNano())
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

	seedIssuanceRepositoryScope(t, ctx, pool)
	return ctx, pool
}

func seedIssuanceRepositoryScope(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx, `INSERT INTO tenant (id, cuit) VALUES
		($1::uuid, '20123456789'), ($2::uuid, '20987654321')`,
		issuanceTestID(1, 1), issuanceTestID(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO application (id, tenant_id, name, state) VALUES
		($1::uuid, $2::uuid, 'app-one', 'active'),
		($3::uuid, $4::uuid, 'app-two', 'active'),
		($5::uuid, $2::uuid, 'app-three', 'active')`,
		issuanceTestID(2, 1), issuanceTestID(1, 1),
		issuanceTestID(2, 2), issuanceTestID(1, 2),
		issuanceTestID(2, 3))
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state) VALUES
		($1::uuid, $2::uuid, 'sandbox', 'test', 'disabled'),
		($3::uuid, $4::uuid, 'sandbox', 'test', 'disabled'),
		($5::uuid, $2::uuid, 'sandbox', 'test', 'disabled'),
		($6::uuid, $4::uuid, 'sandbox', 'test', 'disabled')`,
		issuanceTestID(3, 1), issuanceTestID(1, 1),
		issuanceTestID(3, 2), issuanceTestID(1, 2),
		issuanceTestID(3, 3), issuanceTestID(3, 4))
	if err != nil {
		t.Fatal(err)
	}
	activateTestCredential(t, ctx, pool, issuanceTestID(3, 3))
	activateTestCredential(t, ctx, pool, issuanceTestID(3, 4))
	if _, err := pool.Exec(ctx, `INSERT INTO invoice_number_sequence
		(issuer_cuit, arca_environment, pos_number, cbte_type, last_reserved)
		VALUES ('20123456789', 'sandbox', 1, 1, 0)`); err != nil {
		t.Fatal(err)
	}
}

func activateTestCredential(t *testing.T, ctx context.Context, pool *pgxpool.Pool, credentialID string) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO credential_dek
		(credential_id, dek_version, crypto_environment) VALUES ($1::uuid, 1, 'test')`, credentialID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, 1, 1, $2, $3, 1, $4, 'available')`,
		credentialID, make([]byte, 16), make([]byte, 12), []byte{0x01}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE fiscal_credential
		SET state = 'active', current_version = 1, updated_at = now()
		WHERE id = $1::uuid`, credentialID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func issuanceTestID(prefix, number int) string {
	return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, number)
}

func newTestOperation(id, key string) Operation {
	return Operation{
		ID:                 id,
		TenantID:           issuanceTestID(1, 1),
		ApplicationID:      issuanceTestID(2, 1),
		FiscalCredentialID: issuanceTestID(3, 1),
		ARCAEnvironment:    ARCAEnvironmentSandbox,
		IdempotencyKey:     key,
		RequestHash:        bytes.Repeat([]byte{0xab}, 32),
		RequestPayload:     json.RawMessage(`{"amount": 10.00}`),
		CbteType:           1,
		PosNumber:          1,
		IssueDate:          testDate,
		State:              OperationPending,
	}
}

func newTestAttempt(id, operationID string, number int) Attempt {
	return Attempt{
		ID:            id,
		OperationID:   operationID,
		AttemptNumber: number,
		AttemptKind:   AttemptIssuance,
		Status:        AttemptStarted,
		StartedAt:     testDate,
	}
}

func newTestInvoice(id string, operation Operation, attempt Attempt, number int64) Invoice {
	return Invoice{
		ID:                 id,
		OperationID:        operation.ID,
		AttemptID:          attempt.ID,
		TenantID:           operation.TenantID,
		ApplicationID:      operation.ApplicationID,
		FiscalCredentialID: operation.FiscalCredentialID,
		ARCAEnvironment:    operation.ARCAEnvironment,
		IssuerCUIT:         "20123456789",
		PosNumber:          operation.PosNumber,
		CbteType:           operation.CbteType,
		CbteNumber:         number,
		CAE:                "12345678901234",
		CAEExpirationDate:  testDate.AddDate(1, 0, 0),
		IssueDate:          operation.IssueDate,
		TotalAmount:        "123.45",
		AuthorizedSnapshot: json.RawMessage(`{"cae": "12345678901234"}`),
	}
}

func beginTestTx(t *testing.T, ctx context.Context, pool *pgxpool.Pool) pgx.Tx {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	return tx
}

func commitTestTx(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func rollbackTestTx(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		t.Fatal(err)
	}
}

func createTestOperation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *OperationRepository, operation Operation) {
	t.Helper()
	tx := beginTestTx(t, ctx, pool)
	if err := repo.Create(ctx, tx, operation); err != nil {
		t.Fatalf("create operation: %v", err)
	}
	commitTestTx(t, ctx, tx)
}

func createTestAttempt(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *AttemptRepository, attempt Attempt) {
	t.Helper()
	tx := beginTestTx(t, ctx, pool)
	if err := repo.Create(ctx, tx, attempt); err != nil {
		t.Fatalf("create attempt: %v", err)
	}
	commitTestTx(t, ctx, tx)
}

func createAuthorizedPair(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	operations *OperationRepository, attempts *AttemptRepository,
	operationID, attemptID, key string, posNumber int) (Operation, Attempt) {
	t.Helper()
	finished := testDate.Add(time.Hour)
	operation := newTestOperation(operationID, key)
	operation.State = OperationAuthorized
	operation.FinishedAt = &finished
	operation.PosNumber = posNumber
	attempt := newTestAttempt(attemptID, operation.ID, 1)
	attempt.Status = AttemptARCAAuthorized
	attempt.FinishedAt = &finished
	attempt.ARCAResultCode = stringPtr("A")
	attempt.ARCAResultMessage = stringPtr("approved")
	attempt.ResponseHash = bytes.Repeat([]byte{0xcd}, 32)

	tx := beginTestTx(t, ctx, pool)
	if err := operations.Create(ctx, tx, operation); err != nil {
		t.Fatalf("create authorized operation: %v", err)
	}
	if err := attempts.Create(ctx, tx, attempt); err != nil {
		t.Fatalf("create authorized attempt: %v", err)
	}
	commitTestTx(t, ctx, tx)
	return operation, attempt
}

func SetupIssuanceRepositoryIntegration(t *testing.T) (context.Context, *pgxpool.Pool) {
	return setupIssuanceRepositoryIntegration(t)
}

func IssuanceTestIDExport(prefix, number int) string {
	return issuanceTestID(prefix, number)
}

func NewTestOperationExport() Operation {
	return newTestOperation(issuanceTestID(4, 999), "http-op")
}

func stringPtr(value string) *string {
	return &value
}

func assertRepoError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v; want %v", err, want)
	}
}

func assertJSONEqual(t *testing.T, got, want []byte) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("unmarshal got JSON: %v", err)
	}
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatalf("unmarshal want JSON: %v", err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("JSON = %s; want %s", got, want)
	}
}

func TestPostgresOperationRepository(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	repo := NewOperationRepository()

	operation := newTestOperation(issuanceTestID(4, 1), "operation-key")
	createTestOperation(t, ctx, pool, repo, operation)

	tx := beginTestTx(t, ctx, pool)
	got, err := repo.Get(ctx, tx, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != operation.ID || got.TenantID != operation.TenantID ||
		got.ApplicationID != operation.ApplicationID ||
		got.FiscalCredentialID != operation.FiscalCredentialID ||
		got.ARCAEnvironment != operation.ARCAEnvironment ||
		got.IdempotencyKey != operation.IdempotencyKey ||
		got.CbteType != operation.CbteType ||
		got.PosNumber != operation.PosNumber ||
		got.State != OperationPending ||
		got.FenceGeneration != 0 {
		t.Fatalf("unexpected operation: %+v", got)
	}
	if !bytes.Equal(got.RequestHash, operation.RequestHash) {
		t.Fatal("request hash mismatch")
	}
	assertJSONEqual(t, got.RequestPayload, operation.RequestPayload)
	if got.ProcessingLeaseID != nil || got.ProcessingFenceGeneration != nil ||
		got.StartedProcessingAt != nil || got.FinishedAt != nil {
		t.Fatalf("unexpected nullable operation fields: %+v", got)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatal("operation timestamps were not set")
	}

	byKey, err := repo.GetByIdempotencyKey(ctx, tx, operation.TenantID, operation.ApplicationID, operation.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	if byKey.ID != operation.ID {
		t.Fatalf("idempotent operation = %s; want %s", byKey.ID, operation.ID)
	}
	_, err = repo.GetByIdempotencyKey(ctx, tx, issuanceTestID(1, 2), operation.ApplicationID, operation.IdempotencyKey)
	assertRepoError(t, err, ErrOperationNotFound)
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	locked, err := repo.Lock(ctx, tx, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if locked.ID != operation.ID {
		t.Fatalf("locked operation = %s", locked.ID)
	}
	rollbackTestTx(t, ctx, tx)

	duplicateKey := operation
	duplicateKey.ID = issuanceTestID(4, 2)
	duplicateKey.PosNumber = 2
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repo.Create(ctx, tx, duplicateKey), ErrIdempotencyConflict)
	rollbackTestTx(t, ctx, tx)

	duplicateID := operation
	duplicateID.IdempotencyKey = "operation-key-2"
	duplicateID.PosNumber = 2
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repo.Create(ctx, tx, duplicateID), ErrConflict)
	rollbackTestTx(t, ctx, tx)

	badApplication := operation
	badApplication.ID = issuanceTestID(4, 4)
	badApplication.IdempotencyKey = "operation-key-4"
	badApplication.ApplicationID = issuanceTestID(2, 2)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repo.Create(ctx, tx, badApplication), ErrInvalidReference)
	rollbackTestTx(t, ctx, tx)

	badCredential := operation
	badCredential.ID = issuanceTestID(4, 5)
	badCredential.IdempotencyKey = "operation-key-5"
	badCredential.FiscalCredentialID = issuanceTestID(3, 2)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repo.Create(ctx, tx, badCredential), ErrInvalidFiscalCredential)
	rollbackTestTx(t, ctx, tx)

	badHash := operation
	badHash.ID = issuanceTestID(4, 6)
	badHash.IdempotencyKey = "operation-key-6"
	badHash.RequestHash = bytes.Repeat([]byte{0xab}, 31)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repo.Create(ctx, tx, badHash), ErrValidation)
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	_, err = repo.Get(ctx, tx, issuanceTestID(4, 99))
	assertRepoError(t, err, ErrOperationNotFound)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresAttemptRepository(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operations := NewOperationRepository()
	attempts := NewAttemptRepository()
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := newTestOperation(issuanceTestID(4, 10), "attempt-operation")
	operation.FiscalCredentialID = issuanceTestID(3, 3)
	createTestOperation(t, ctx, pool, operations, operation)

	finished := testDate.Add(time.Hour)
	first := newTestAttempt(issuanceTestID(5, 1), operation.ID, 1)
	first.Status = AttemptTransportFailed
	first.FinishedAt = &finished
	first.TransportErrorCode = stringPtr("timeout")
	first.TransportErrorMessage = stringPtr("transport timed out")
	first.ResponseHash = bytes.Repeat([]byte{0x01}, 32)
	second := newTestAttempt(issuanceTestID(5, 2), operation.ID, 2)
	third := newTestAttempt(issuanceTestID(5, 3), operation.ID, 3)
	third.Status = AttemptARCARejected
	third.FinishedAt = &finished
	third.ARCAResultCode = stringPtr("R")
	third.ARCAResultMessage = stringPtr("rejected")

	tx := beginTestTx(t, ctx, pool)
	for _, attempt := range []Attempt{first, second, third} {
		if err := attempts.Create(ctx, tx, attempt); err != nil {
			t.Fatalf("create attempt %d: %v", attempt.AttemptNumber, err)
		}
	}
	commitTestTx(t, ctx, tx)

	leaseID := issuanceTestID(9, 70)
	if _, err := pool.Exec(ctx, `INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, operation_fence_generation,
		 started_at, heartbeat_at, state)
		VALUES ($1::uuid, 'test', 1, $2::uuid, $3::uuid, $4, $5::uuid,
			5::numeric, 1, now(), now(), 'open')`,
		leaseID, operation.ID, worker.InstanceID, worker.WorkerID, worker.ProcessEpoch); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE invoice_operation SET state = 'processing',
		fence_generation = 1, processing_lease_id = $1::uuid, processing_fence_generation = 1
		WHERE id = $2::uuid`, leaseID, operation.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE issuance_attempt SET processing_lease_id = $1::uuid,
		operation_fence_generation = 1 WHERE operation_id = $2::uuid`, leaseID, operation.ID); err != nil {
		t.Fatal(err)
	}
	fence := int64(1)

	tx = beginTestTx(t, ctx, pool)
	got, err := attempts.GetByOperationAndID(ctx, tx, operation.ID, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != AttemptStarted || got.AttemptKind != AttemptIssuance ||
		got.AttemptNumber != 2 || got.FinishedAt != nil {
		t.Fatalf("unexpected started attempt: %+v", got)
	}
	firstGot, err := attempts.GetByOperationAndID(ctx, tx, operation.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if firstGot.TransportErrorCode == nil || *firstGot.TransportErrorCode != "timeout" ||
		firstGot.TransportErrorMessage == nil || *firstGot.TransportErrorMessage != "transport timed out" {
		t.Fatalf("transport fields were not preserved: %+v", firstGot)
	}
	list, err := attempts.ListByOperation(ctx, tx, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].AttemptNumber != 1 || list[1].AttemptNumber != 2 || list[2].AttemptNumber != 3 {
		t.Fatalf("unexpected attempt order: %+v", list)
	}
	empty, err := attempts.ListByOperation(ctx, tx, issuanceTestID(4, 99))
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("attempts for missing operation = %d", len(empty))
	}
	_, err = attempts.GetByOperationAndID(ctx, tx, issuanceTestID(4, 99), second.ID)
	assertRepoError(t, err, ErrAttemptNotFound)
	rollbackTestTx(t, ctx, tx)

	duplicateNumber := newTestAttempt(issuanceTestID(5, 4), operation.ID, 1)
	duplicateNumber.Status = AttemptTransportFailed
	duplicateNumber.FinishedAt = &finished
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, attempts.Create(ctx, tx, duplicateNumber), ErrConflict)
	rollbackTestTx(t, ctx, tx)

	secondActive := newTestAttempt(issuanceTestID(5, 5), operation.ID, 4)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, attempts.Create(ctx, tx, secondActive), ErrConflict)
	rollbackTestTx(t, ctx, tx)

	second.Status = AttemptARCAAuthorized
	second.FinishedAt = &finished
	second.ARCAResultCode = stringPtr("A")
	second.ARCAResultMessage = stringPtr("approved")
	second.ResponseHash = bytes.Repeat([]byte{0x02}, 32)
	second.ProcessingLeaseID = &leaseID
	second.OperationFenceGeneration = &fence
	tx = beginTestTx(t, ctx, pool)
	if err := attempts.UpdateResult(ctx, tx, second); err != nil {
		t.Fatal(err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	updated, err := attempts.GetByOperationAndID(ctx, tx, operation.ID, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != AttemptARCAAuthorized || updated.FinishedAt == nil ||
		updated.ARCAResultCode == nil || *updated.ARCAResultCode != "A" ||
		!bytes.Equal(updated.ResponseHash, second.ResponseHash) {
		t.Fatalf("attempt result was not updated: %+v", updated)
	}
	assertRepoError(t, attempts.UpdateResult(ctx, tx, second), ErrAttemptFinished)
	rollbackTestTx(t, ctx, tx)

	missing := newTestAttempt(issuanceTestID(5, 99), operation.ID, 5)
	missing.Status = AttemptUncertain
	missing.FinishedAt = &finished
	missing.ProcessingLeaseID = &leaseID
	missing.OperationFenceGeneration = &fence
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, attempts.UpdateResult(ctx, tx, missing), ErrAttemptNotFound)
	rollbackTestTx(t, ctx, tx)

	invalidStatus := newTestAttempt(issuanceTestID(5, 6), operation.ID, 5)
	invalidStatus.Status = AttemptStatus("unknown")
	invalidStatus.FinishedAt = &finished
	invalidStatus.ProcessingLeaseID = &leaseID
	invalidStatus.OperationFenceGeneration = &fence
	tx = beginTestTx(t, ctx, pool)
	invalidStored := newTestAttempt(issuanceTestID(5, 6), operation.ID, 5)
	invalidStored.ProcessingLeaseID = &leaseID
	invalidStored.OperationFenceGeneration = &fence
	if err := attempts.Create(ctx, tx, invalidStored); err != nil {
		t.Fatal(err)
	}
	assertRepoError(t, attempts.UpdateResult(ctx, tx, invalidStatus), ErrInvalidTransition)
	rollbackTestTx(t, ctx, tx)

	missingFinishedAt := newTestAttempt(issuanceTestID(5, 8), operation.ID, 7)
	missingFinishedAt.Status = AttemptUncertain
	missingFinishedAt.ProcessingLeaseID = &leaseID
	missingFinishedAt.OperationFenceGeneration = &fence
	tx = beginTestTx(t, ctx, pool)
	missingStored := newTestAttempt(issuanceTestID(5, 8), operation.ID, 7)
	missingStored.ProcessingLeaseID = &leaseID
	missingStored.OperationFenceGeneration = &fence
	if err := attempts.Create(ctx, tx, missingStored); err != nil {
		t.Fatal(err)
	}
	assertRepoError(t, attempts.UpdateResult(ctx, tx, missingFinishedAt), ErrInvalidTransition)
	rollbackTestTx(t, ctx, tx)

	badReference := newTestAttempt(issuanceTestID(5, 10), issuanceTestID(4, 99), 1)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, attempts.Create(ctx, tx, badReference), ErrInvalidReference)
	rollbackTestTx(t, ctx, tx)

	badResponseHash := newTestAttempt(issuanceTestID(5, 11), operation.ID, 9)
	badResponseHash.Status = AttemptTransportFailed
	badResponseHash.FinishedAt = &finished
	badResponseHash.ResponseHash = bytes.Repeat([]byte{0x02}, 31)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, attempts.Create(ctx, tx, badResponseHash), ErrValidation)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresInvoiceRepository(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operations := NewOperationRepository()
	attempts := NewAttemptRepository()
	invoices := NewInvoiceRepository()

	operation, attempt := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 20), issuanceTestID(5, 20), "invoice-operation", 1)
	invoice := newTestInvoice(issuanceTestID(6, 1), operation, attempt, 1)

	tx := beginTestTx(t, ctx, pool)
	if err := invoices.Create(ctx, tx, invoice); err != nil {
		t.Fatal(err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	got, err := invoices.Get(ctx, tx, invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OperationID != operation.ID || got.AttemptID != attempt.ID ||
		got.IssuerCUIT != "20123456789" || got.CbteNumber != 1 ||
		got.TotalAmount != "123.45" {
		t.Fatalf("unexpected invoice: %+v", got)
	}
	if got.IssueDate.Format("2006-01-02") != testDate.Format("2006-01-02") ||
		got.CAEExpirationDate.Format("2006-01-02") != testDate.AddDate(1, 0, 0).Format("2006-01-02") {
		t.Fatalf("unexpected invoice dates: %+v", got)
	}
	assertJSONEqual(t, got.AuthorizedSnapshot, invoice.AuthorizedSnapshot)
	if got.CreatedAt.IsZero() {
		t.Fatal("invoice created_at was not set")
	}
	byOperation, err := invoices.GetByOperation(ctx, tx, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if byOperation.ID != invoice.ID {
		t.Fatalf("invoice by operation = %s; want %s", byOperation.ID, invoice.ID)
	}
	byIdentity, err := invoices.GetByFiscalIdentity(ctx, tx, invoice.IssuerCUIT,
		invoice.ARCAEnvironment, invoice.PosNumber, invoice.CbteType, invoice.CbteNumber)
	if err != nil {
		t.Fatal(err)
	}
	if byIdentity.ID != invoice.ID {
		t.Fatalf("invoice by fiscal identity = %s; want %s", byIdentity.ID, invoice.ID)
	}
	_, err = invoices.Get(ctx, tx, issuanceTestID(6, 99))
	assertRepoError(t, err, ErrInvoiceNotFound)
	rollbackTestTx(t, ctx, tx)

	duplicateOperation := newTestInvoice(issuanceTestID(6, 2), operation, attempt, 2)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, duplicateOperation), ErrConflict)
	rollbackTestTx(t, ctx, tx)

	operation2, attempt2 := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 21), issuanceTestID(5, 21), "invoice-operation-2", 1)
	duplicateIdentity := newTestInvoice(issuanceTestID(6, 3), operation2, attempt2, 1)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, duplicateIdentity), ErrConflict)
	rollbackTestTx(t, ctx, tx)

	wrongScopeOperation, wrongScopeAttempt := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 22), issuanceTestID(5, 22), "invoice-scope", 1)
	wrongScope := newTestInvoice(issuanceTestID(6, 4), wrongScopeOperation, wrongScopeAttempt, 2)
	wrongScope.PosNumber = 2
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, wrongScope), ErrInvalidReference)
	rollbackTestTx(t, ctx, tx)

	wrongCUITOperation, wrongCUITAttempt := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 23), issuanceTestID(5, 23), "invoice-cuit", 1)
	wrongCUIT := newTestInvoice(issuanceTestID(6, 5), wrongCUITOperation, wrongCUITAttempt, 3)
	wrongCUIT.IssuerCUIT = "20987654321"
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, wrongCUIT), ErrInvalidReference)
	rollbackTestTx(t, ctx, tx)

	wrongAttemptOperation, wrongAttemptOperationAttempt := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 24), issuanceTestID(5, 24), "invoice-attempt", 1)
	wrongAttempt := newTestInvoice(issuanceTestID(6, 6), wrongAttemptOperation, wrongCUITAttempt, 4)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, wrongAttempt), ErrInvalidReference)
	rollbackTestTx(t, ctx, tx)

	operation3, _ := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 25), issuanceTestID(5, 25), "invoice-operation-3", 1)
	startedAttempt := newTestAttempt(issuanceTestID(5, 26), operation3.ID, 2)
	tx = beginTestTx(t, ctx, pool)
	if err := attempts.Create(ctx, tx, startedAttempt); err != nil {
		t.Fatal(err)
	}
	notAuthorizedAttempt := newTestInvoice(issuanceTestID(6, 7), operation3, startedAttempt, 5)
	assertRepoError(t, invoices.Create(ctx, tx, notAuthorizedAttempt), ErrInvoiceNotAuthorized)
	rollbackTestTx(t, ctx, tx)

	pendingOperation := newTestOperation(issuanceTestID(4, 26), "invoice-operation-4")
	createTestOperation(t, ctx, pool, operations, pendingOperation)
	authorizedAttempt := newTestAttempt(issuanceTestID(5, 27), pendingOperation.ID, 1)
	authorizedAttempt.Status = AttemptARCAAuthorized
	authorizedAttempt.FinishedAt = &finishedTestTime
	createTestAttempt(t, ctx, pool, attempts, authorizedAttempt)
	notAuthorizedOperation := newTestInvoice(issuanceTestID(6, 8), pendingOperation, authorizedAttempt, 6)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, notAuthorizedOperation), ErrInvoiceNotAuthorized)
	rollbackTestTx(t, ctx, tx)

	badSnapshot := newTestInvoice(issuanceTestID(6, 9), wrongAttemptOperation, wrongAttemptOperationAttempt, 7)
	badSnapshot.AuthorizedSnapshot = json.RawMessage(`[]`)
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, invoices.Create(ctx, tx, badSnapshot), ErrValidation)
	rollbackTestTx(t, ctx, tx)
}

var finishedTestTime = testDate.Add(time.Hour)

func TestPostgresSharedTransactionRollback(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operations := NewOperationRepository()
	attempts := NewAttemptRepository()

	operation := newTestOperation(issuanceTestID(4, 30), "rollback-operation")
	attempt := newTestAttempt(issuanceTestID(5, 30), operation.ID, 1)

	tx := beginTestTx(t, ctx, pool)
	if err := operations.Create(ctx, tx, operation); err != nil {
		t.Fatal(err)
	}
	if err := attempts.Create(ctx, tx, attempt); err != nil {
		t.Fatal(err)
	}
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	_, err := operations.Get(ctx, tx, operation.ID)
	assertRepoError(t, err, ErrOperationNotFound)
	_, err = attempts.GetByOperationAndID(ctx, tx, operation.ID, attempt.ID)
	assertRepoError(t, err, ErrAttemptNotFound)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresOperationGetForScope(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	repo := NewOperationRepository()
	operation := newTestOperation(issuanceTestID(4, 70), "scope-op")
	createTestOperation(t, ctx, pool, repo, operation)

	tx := beginTestTx(t, ctx, pool)
	got, err := repo.GetForScope(ctx, tx, operation.TenantID, operation.ApplicationID, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != operation.ID {
		t.Fatalf("got = %s", got.ID)
	}
	_, err = repo.GetForScope(ctx, tx, issuanceTestID(1, 2), operation.ApplicationID, operation.ID)
	assertRepoError(t, err, ErrOperationNotFound)
	_, err = repo.GetForScope(ctx, tx, operation.TenantID, issuanceTestID(2, 2), operation.ID)
	assertRepoError(t, err, ErrOperationNotFound)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresOperationLockSerializes(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	repo := NewOperationRepository()

	operation := newTestOperation(issuanceTestID(4, 40), "lock-operation")
	createTestOperation(t, ctx, pool, repo, operation)

	tx1 := beginTestTx(t, ctx, pool)
	if _, err := repo.Lock(ctx, tx1, operation.ID); err != nil {
		t.Fatal(err)
	}
	tx2 := beginTestTx(t, ctx, pool)
	lockCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	_, err := repo.Lock(lockCtx, tx2, operation.ID)
	if err == nil {
		t.Fatal("second lock did not wait for the first transaction")
	}
	_ = tx2.Rollback(ctx)
	rollbackTestTx(t, ctx, tx1)

	tx3 := beginTestTx(t, ctx, pool)
	if _, err := repo.Lock(ctx, tx3, operation.ID); err != nil {
		t.Fatalf("lock after rollback: %v", err)
	}
	rollbackTestTx(t, ctx, tx3)
}
