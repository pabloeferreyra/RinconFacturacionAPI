package issuance

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func numberTestIdentity() NumberSequenceIdentity {
	return NumberSequenceIdentity{
		IssuerCUIT:      "20123456789",
		ARCAEnvironment: ARCAEnvironmentSandbox,
		PosNumber:       1,
		CbteType:        1,
	}
}

func numberTestIdentityFor(cuit string, environment ARCAEnvironment, pos, cbteType int) NumberSequenceIdentity {
	return NumberSequenceIdentity{
		IssuerCUIT:      cuit,
		ARCAEnvironment: environment,
		PosNumber:       pos,
		CbteType:        cbteType,
	}
}

func initializeNumberSequence(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	identity NumberSequenceIdentity, lastAuthorized int64) NumberSequence {
	t.Helper()
	tx := beginTestTx(t, ctx, pool)
	sequence, err := NewNumberSequenceRepository().Initialize(ctx, tx, identity, lastAuthorized)
	if err != nil {
		t.Fatalf("initialize sequence: %v", err)
	}
	commitTestTx(t, ctx, tx)
	return sequence
}

func readNumberSequence(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	identity NumberSequenceIdentity) (int64, bool) {
	t.Helper()
	var last int64
	err := pool.QueryRow(ctx, `SELECT last_reserved FROM invoice_number_sequence
		WHERE issuer_cuit = $1 AND arca_environment = $2
		  AND pos_number = $3 AND cbte_type = $4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType).Scan(&last)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false
	}
	if err != nil {
		t.Fatalf("read sequence: %v", err)
	}
	return last, true
}

func readNumberSequenceNumbers(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	identity NumberSequenceIdentity) (authorized, reserved int64, ok bool) {
	t.Helper()
	err := pool.QueryRow(ctx, `SELECT last_authorized, last_reserved FROM invoice_number_sequence
		WHERE issuer_cuit = $1 AND arca_environment = $2
		  AND pos_number = $3 AND cbte_type = $4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType).Scan(&authorized, &reserved)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, false
	}
	if err != nil {
		t.Fatalf("read sequence numbers: %v", err)
	}
	return authorized, reserved, true
}

func numberOperationIn(pos int, number *int64) func(*Operation) {
	return func(operation *Operation) {
		operation.PosNumber = pos
		operation.CbteNumber = number
	}
}

func createNumberOperation(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	id, key string, mutate func(*Operation)) Operation {
	t.Helper()
	operation := newTestOperation(id, key)
	operation.FiscalCredentialID = issuanceTestID(3, 3)
	if mutate != nil {
		mutate(&operation)
	}
	tx := beginTestTx(t, ctx, pool)
	if err := NewOperationRepository().Create(ctx, tx, operation); err != nil {
		t.Fatalf("create operation: %v", err)
	}
	commitTestTx(t, ctx, tx)
	return operation
}

func assignNumber(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	identity NumberSequenceIdentity, operationID string) int64 {
	t.Helper()
	number, err := tryAssignNumber(ctx, pool, identity, operationID)
	if err != nil {
		t.Fatalf("assign number: %v", err)
	}
	return number
}

func tryAssignNumber(ctx context.Context, pool *pgxpool.Pool,
	identity NumberSequenceIdentity, operationID string) (int64, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	number, err := NewNumberSequenceRepository().Assign(ctx, tx, AssignNumberRequest{
		NumberSequenceIdentity: identity,
		OperationID:            operationID,
	})
	if err != nil {
		return 0, err
	}
	return number, tx.Commit(ctx)
}

func setOperationState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id, state string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE invoice_operation
		SET state = $2, updated_at = clock_timestamp() WHERE id = $1::uuid`, id, state); err != nil {
		t.Fatalf("set operation state: %v", err)
	}
}

func readOperationNumber(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string) *int64 {
	t.Helper()
	var number *int64
	if err := pool.QueryRow(ctx, `SELECT cbte_number FROM invoice_operation
		WHERE id = $1::uuid`, id).Scan(&number); err != nil {
		t.Fatalf("read operation number: %v", err)
	}
	return number
}

func TestPostgresNumberSequenceInitialize(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 9, 1)
	repository := NewNumberSequenceRepository()

	sequence := initializeNumberSequence(t, ctx, pool, identity, 0)
	if sequence.LastAuthorized != 0 || sequence.LastReserved != 0 || sequence.UpdatedAt.IsZero() || sequence.PosNumber != 9 {
		t.Fatalf("unexpected initialized sequence: %+v", sequence)
	}

	tx := beginTestTx(t, ctx, pool)
	_, err := repository.Initialize(ctx, tx, identity, 0)
	assertRepoError(t, err, ErrConflict)
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	_, err = repository.Initialize(ctx, tx, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 10, 1), -1)
	assertRepoError(t, err, ErrValidation)
	rollbackTestTx(t, ctx, tx)

	initialized := initializeNumberSequence(t, ctx, pool, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 11, 1), 7)
	if initialized.LastAuthorized != 7 || initialized.LastReserved != 7 {
		t.Fatalf("initialized numbers = %d/%d; want 7/7", initialized.LastAuthorized, initialized.LastReserved)
	}

	tx = beginTestTx(t, ctx, pool)
	synced, err := repository.Synchronize(ctx, tx, initialized.NumberSequenceIdentity, 3)
	if err != nil {
		t.Fatalf("synchronize backwards: %v", err)
	}
	if synced.LastAuthorized != 7 || synced.LastReserved != 7 {
		t.Fatalf("synchronized numbers = %d/%d; want monotonic 7/7", synced.LastAuthorized, synced.LastReserved)
	}
	synced, err = repository.Synchronize(ctx, tx, initialized.NumberSequenceIdentity, 9)
	if err != nil {
		t.Fatalf("synchronize forwards: %v", err)
	}
	if synced.LastAuthorized != 9 || synced.LastReserved != 7 {
		t.Fatalf("synchronized numbers = %d/%d; want 9/7", synced.LastAuthorized, synced.LastReserved)
	}
	_, err = repository.Synchronize(ctx, tx, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 12, 1), 1)
	assertRepoError(t, err, ErrNumberSequenceNotInitialized)
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, repository.CheckAvailability(ctx, tx, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 12, 1)), ErrNumberSequenceNotInitialized)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresNumberSequenceAssignConsecutive(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	first := createNumberOperation(t, ctx, pool, issuanceTestID(4, 300), "number-consecutive-1", nil)
	second := createNumberOperation(t, ctx, pool, issuanceTestID(4, 301), "number-consecutive-2", nil)

	if number := assignNumber(t, ctx, pool, identity, first.ID); number != 1 {
		t.Fatalf("first number = %d; want 1", number)
	}
	setOperationState(t, ctx, pool, first.ID, "authorized")
	if number := assignNumber(t, ctx, pool, identity, second.ID); number != 2 {
		t.Fatalf("second number = %d; want 2", number)
	}
	if last, ok := readNumberSequence(t, ctx, pool, identity); !ok || last != 2 {
		t.Fatalf("last_reserved = %d/%v; want 2", last, ok)
	}
}

func assertNumberScopeIsolation(t *testing.T, identity NumberSequenceIdentity, otherTenant bool) {
	t.Helper()
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	initializeNumberSequence(t, ctx, pool, identity, 4)
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 310), "number-isolation", func(operation *Operation) {
		if otherTenant {
			operation.TenantID = issuanceTestID(1, 2)
			operation.ApplicationID = issuanceTestID(2, 2)
			operation.FiscalCredentialID = issuanceTestID(3, 4)
		}
		operation.ARCAEnvironment = identity.ARCAEnvironment
		operation.PosNumber = identity.PosNumber
		operation.CbteType = identity.CbteType
	})
	if number := assignNumber(t, ctx, pool, identity, operation.ID); number != 5 {
		t.Fatalf("number = %d; want 5", number)
	}
	if last, ok := readNumberSequence(t, ctx, pool, numberTestIdentity()); !ok || last != 0 {
		t.Fatalf("base sequence changed to %d/%v", last, ok)
	}
}

func TestPostgresNumberSequenceIsolationByCUIT(t *testing.T) {
	assertNumberScopeIsolation(t, numberTestIdentityFor("20987654321", ARCAEnvironmentSandbox, 1, 1), true)
}

func TestPostgresNumberSequenceIsolationByEnvironment(t *testing.T) {
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentProduction, 1, 1)
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	if _, err := pool.Exec(ctx, `INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ($1::uuid, $2::uuid, 'production', 'test', 'disabled')`,
		issuanceTestID(3, 10), issuanceTestID(1, 1)); err != nil {
		t.Fatal(err)
	}
	initializeNumberSequence(t, ctx, pool, identity, 4)
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 311), "number-environment", func(operation *Operation) {
		operation.FiscalCredentialID = issuanceTestID(3, 10)
		operation.ARCAEnvironment = ARCAEnvironmentProduction
	})
	if number := assignNumber(t, ctx, pool, identity, operation.ID); number != 5 {
		t.Fatalf("number = %d; want 5", number)
	}
	if last, ok := readNumberSequence(t, ctx, pool, numberTestIdentity()); !ok || last != 0 {
		t.Fatalf("sandbox sequence changed to %d/%v", last, ok)
	}
}

func TestPostgresNumberSequenceIsolationByPosNumber(t *testing.T) {
	assertNumberScopeIsolation(t, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 7, 1), false)
}

func TestPostgresNumberSequenceIsolationByCbteType(t *testing.T) {
	assertNumberScopeIsolation(t, numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 1, 6), false)
}

func TestPostgresNumberSequenceConcurrentAssign(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	first := createNumberOperation(t, ctx, pool, issuanceTestID(4, 320), "number-concurrent-1", nil)
	second := createNumberOperation(t, ctx, pool, issuanceTestID(4, 321), "number-concurrent-2", nil)

	var wg sync.WaitGroup
	results := make([]int64, 2)
	errs := make([]error, 2)
	for index, operation := range []Operation{first, second} {
		wg.Add(1)
		go func(index int, operationID string) {
			defer wg.Done()
			results[index], errs[index] = tryAssignNumber(ctx, pool, identity, operationID)
		}(index, operation.ID)
	}
	wg.Wait()

	succeeded := 0
	for index, err := range errs {
		switch {
		case err == nil:
			succeeded++
			if results[index] != 1 {
				t.Fatalf("assigned number = %d; want 1", results[index])
			}
		case errors.Is(err, ErrNumberSequenceBlocked):
		default:
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful assignments = %d; want 1", succeeded)
	}
	if last, ok := readNumberSequence(t, ctx, pool, identity); !ok || last != 1 {
		t.Fatalf("last_reserved = %d/%v; want 1", last, ok)
	}
	var assigned int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice_operation
		WHERE issuer_cuit = $1 AND arca_environment = $2 AND pos_number = $3
		  AND cbte_type = $4 AND cbte_number = 1`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if assigned != 1 {
		t.Fatalf("operations holding number 1 = %d; want 1", assigned)
	}
}

func TestPostgresNumberSequenceBlocksUncertainOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	blocking := createNumberOperation(t, ctx, pool, issuanceTestID(4, 330), "number-uncertain-1", nil)
	if number := assignNumber(t, ctx, pool, identity, blocking.ID); number != 1 {
		t.Fatalf("number = %d; want 1", number)
	}
	setOperationState(t, ctx, pool, blocking.ID, "uncertain")

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 331), "number-uncertain-2", nil)
	_, err := tryAssignNumber(ctx, pool, identity, next.ID)
	assertRepoError(t, err, ErrNumberSequenceBlocked)
	if number := readOperationNumber(t, ctx, pool, blocking.ID); number == nil || *number != 1 {
		t.Fatalf("uncertain number was released: %v", number)
	}
	if number := readOperationNumber(t, ctx, pool, next.ID); number != nil {
		t.Fatalf("blocked operation got number %d", *number)
	}
	if last, _ := readNumberSequence(t, ctx, pool, identity); last != 1 {
		t.Fatalf("last_reserved = %d; want 1", last)
	}
}

func TestPostgresNumberSequenceBlocksProcessingOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 340)
	seedRecoverableLease(t, ctx, pool, worker, operationID,
		issuanceTestID(9, 340), issuanceTestID(5, 340), "number-processing-1", 31)
	if _, err := pool.Exec(ctx, `UPDATE invoice_operation SET cbte_number = 1
		WHERE id = $1::uuid`, operationID); err != nil {
		t.Fatal(err)
	}

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 341), "number-processing-2", nil)
	_, err := tryAssignNumber(ctx, pool, identity, next.ID)
	assertRepoError(t, err, ErrNumberSequenceBlocked)
	if number := readOperationNumber(t, ctx, pool, operationID); number == nil || *number != 1 {
		t.Fatalf("processing number was released: %v", number)
	}
}

func TestPostgresNumberSequenceReusesRejectedNumber(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	rejected := createNumberOperation(t, ctx, pool, issuanceTestID(4, 350), "number-rejected-1", nil)
	assignNumber(t, ctx, pool, identity, rejected.ID)
	setOperationState(t, ctx, pool, rejected.ID, "rejected")

	reused := createNumberOperation(t, ctx, pool, issuanceTestID(4, 351), "number-rejected-2", nil)
	if number := assignNumber(t, ctx, pool, identity, reused.ID); number != 1 {
		t.Fatalf("reused number = %d; want 1", number)
	}
	if last, _ := readNumberSequence(t, ctx, pool, identity); last != 1 {
		t.Fatalf("last_reserved = %d; want 1", last)
	}
	if count := leaseCount(t, ctx, pool, `SELECT count(*) FROM invoice_operation
		WHERE issuer_cuit = '20123456789' AND arca_environment = 'sandbox'
		  AND pos_number = 1 AND cbte_type = 1 AND cbte_number = 1 AND state = 'rejected'`); count != 1 {
		t.Fatalf("rejected history rows = %d; want 1", count)
	}
}

func TestPostgresNumberSequenceConsumesAuthorizedNumber(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	approved := createNumberOperation(t, ctx, pool, issuanceTestID(4, 360), "number-authorized-1", nil)
	assignNumber(t, ctx, pool, identity, approved.ID)
	setOperationState(t, ctx, pool, approved.ID, "authorized")

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 361), "number-authorized-2", nil)
	if number := assignNumber(t, ctx, pool, identity, next.ID); number != 2 {
		t.Fatalf("number after authorization = %d; want 2", number)
	}
}

func TestPostgresNumberSequence602DoesNotReleaseNumber(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	uncertain := createNumberOperation(t, ctx, pool, issuanceTestID(4, 370), "number-602-1", nil)
	assignNumber(t, ctx, pool, identity, uncertain.ID)
	setOperationState(t, ctx, pool, uncertain.ID, "uncertain")

	tx := beginTestTx(t, ctx, pool)
	if _, err := NewNumberSequenceRepository().Synchronize(ctx, tx, identity, 0); err != nil {
		t.Fatalf("synchronize after 602: %v", err)
	}
	commitTestTx(t, ctx, tx)

	if last, _ := readNumberSequence(t, ctx, pool, identity); last != 1 {
		t.Fatalf("last_reserved after 602 = %d; want 1", last)
	}
	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 371), "number-602-2", nil)
	_, err := tryAssignNumber(ctx, pool, identity, next.ID)
	assertRepoError(t, err, ErrNumberSequenceBlocked)
	if number := readOperationNumber(t, ctx, pool, uncertain.ID); number == nil || *number != 1 {
		t.Fatalf("602 released the number: %v", number)
	}
}

func TestPostgresNumberSequenceAssignmentRollback(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 380), "number-rollback", nil)

	tx := beginTestTx(t, ctx, pool)
	number, err := NewNumberSequenceRepository().Assign(ctx, tx, AssignNumberRequest{
		NumberSequenceIdentity: identity,
		OperationID:            operation.ID,
	})
	if err != nil || number != 1 {
		t.Fatalf("assign in transaction: number=%d err=%v", number, err)
	}
	rollbackTestTx(t, ctx, tx)

	if last, _ := readNumberSequence(t, ctx, pool, identity); last != 0 {
		t.Fatalf("last_reserved after rollback = %d; want 0", last)
	}
	if number := readOperationNumber(t, ctx, pool, operation.ID); number != nil {
		t.Fatalf("operation kept number %d after rollback", *number)
	}
}

func TestPostgresNumberSequenceOperationLookup(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 390), "number-lookup", nil)
	tx := beginTestTx(t, ctx, pool)
	_, err := NewOperationRepository().CbteNumber(ctx, tx, operation.ID)
	assertRepoError(t, err, ErrNumberNotAssigned)
	rollbackTestTx(t, ctx, tx)

	assignNumber(t, ctx, pool, numberTestIdentity(), operation.ID)
	tx = beginTestTx(t, ctx, pool)
	number, err := NewOperationRepository().CbteNumber(ctx, tx, operation.ID)
	if err != nil || number != 1 {
		t.Fatalf("lookup number=%d err=%v; want 1", number, err)
	}
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresInvoiceNumberCoherence(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operations := NewOperationRepository()
	attempts := NewAttemptRepository()
	invoices := NewInvoiceRepository()

	number := int64(5)
	finished := testDate.Add(1)
	operation := newTestOperation(issuanceTestID(4, 400), "number-invoice")
	operation.State = OperationAuthorized
	operation.FinishedAt = &finished
	operation.CbteNumber = &number
	attempt := newTestAttempt(issuanceTestID(5, 400), operation.ID, 1)
	attempt.Status = AttemptARCAAuthorized
	attempt.FinishedAt = &finished
	attempt.ARCAResultCode = stringPtr("A")
	attempt.ARCAResultMessage = stringPtr("approved")

	tx := beginTestTx(t, ctx, pool)
	if err := operations.Create(ctx, tx, operation); err != nil {
		t.Fatalf("create operation: %v", err)
	}
	if err := attempts.Create(ctx, tx, attempt); err != nil {
		t.Fatalf("create attempt: %v", err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	if err := invoices.Create(ctx, tx, newTestInvoice(issuanceTestID(6, 400), operation, attempt, 5)); err != nil {
		t.Fatalf("create coherent invoice: %v", err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	err := invoices.Create(ctx, tx, newTestInvoice(issuanceTestID(6, 401), operation, attempt, 6))
	assertRepoError(t, err, ErrValidation)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresOperationNumberImmutable(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 410), "number-immutable", nil)
	assignNumber(t, ctx, pool, numberTestIdentity(), operation.ID)

	_, err := pool.Exec(ctx, `UPDATE invoice_operation SET cbte_number = 2 WHERE id = $1::uuid`, operation.ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" ||
		pgErr.Message != "operation number is immutable once assigned" {
		t.Fatalf("arbitrary number update error = %v", err)
	}
	if number := readOperationNumber(t, ctx, pool, operation.ID); number == nil || *number != 1 {
		t.Fatalf("number changed to %v", number)
	}
}

func TestPostgresAcquireLeaseAssignsNumber(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 420), "number-lease-issuance")
	createLeaseOperation(t, ctx, pool, operation)

	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	if result.CbteNumber == nil || *result.CbteNumber != 1 {
		t.Fatalf("acquired number = %v; want 1", result.CbteNumber)
	}
	if result.IssuerCUIT != "20123456789" {
		t.Fatalf("issuer CUIT = %q", result.IssuerCUIT)
	}
	if last, _ := readNumberSequence(t, ctx, pool, numberTestIdentity()); last != 1 {
		t.Fatalf("last_reserved = %d; want 1", last)
	}
	if number := readOperationNumber(t, ctx, pool, operation.ID); number == nil || *number != 1 {
		t.Fatalf("stored number = %v; want 1", number)
	}
}

func TestPostgresAcquireLeaseRequiresInitializedSequence(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 421), "number-lease-uninitialized")
	operation.PosNumber = 2
	createLeaseOperation(t, ctx, pool, operation)

	_, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrNumberSequenceNotInitialized)
	assertLeaseUntouched(t, ctx, pool, operation.ID)
	if number := readOperationNumber(t, ctx, pool, operation.ID); number != nil {
		t.Fatalf("operation got number %d without a sequence", *number)
	}
}

func TestPostgresAcquireLeaseReconciliationDoesNotAssign(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 422), "number-lease-reconciliation")
	operation.State = OperationUncertain
	createLeaseOperation(t, ctx, pool, operation)

	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptReconciliation, worker))
	if err != nil {
		t.Fatalf("acquire reconciliation lease: %v", err)
	}
	if result.CbteNumber != nil {
		t.Fatalf("reconciliation assigned number %d", *result.CbteNumber)
	}
	if last, _ := readNumberSequence(t, ctx, pool, numberTestIdentity()); last != 0 {
		t.Fatalf("reconciliation changed last_reserved to %d", last)
	}
}

func TestPostgresNumberSequenceDoesNotReuseBelowAuthorized(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 21, 1)
	initializeNumberSequence(t, ctx, pool, identity, 2)

	rejectedNumber := int64(1)
	rejected := createNumberOperation(t, ctx, pool, issuanceTestID(4, 430), "number-floor-rejected", numberOperationIn(21, &rejectedNumber))
	setOperationState(t, ctx, pool, rejected.ID, "rejected")
	authorizedNumber := int64(2)
	authorized := createNumberOperation(t, ctx, pool, issuanceTestID(4, 431), "number-floor-authorized", numberOperationIn(21, &authorizedNumber))
	setOperationState(t, ctx, pool, authorized.ID, "authorized")

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 432), "number-floor-next", numberOperationIn(21, nil))
	if number := assignNumber(t, ctx, pool, identity, next.ID); number != 3 {
		t.Fatalf("number = %d; want 3", number)
	}
	if authorizedNumber, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorizedNumber != 2 || reserved != 3 {
		t.Fatalf("sequence = %d/%d/%v; want 2/3/true", authorizedNumber, reserved, ok)
	}
}

func TestPostgresNumberSequenceDoesNotReuseBelowARCAFloor(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 22, 1)
	initializeNumberSequence(t, ctx, pool, identity, 5)

	rejectedNumber := int64(1)
	rejected := createNumberOperation(t, ctx, pool, issuanceTestID(4, 433), "number-arca-floor-rejected", numberOperationIn(22, &rejectedNumber))
	setOperationState(t, ctx, pool, rejected.ID, "rejected")

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 434), "number-arca-floor-next", numberOperationIn(22, nil))
	if number := assignNumber(t, ctx, pool, identity, next.ID); number != 6 {
		t.Fatalf("number = %d; want 6", number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 5 || reserved != 6 {
		t.Fatalf("sequence = %d/%d/%v; want 5/6/true", authorized, reserved, ok)
	}
}

func TestPostgresNumberSequenceReusesLowestRejectedAboveFloor(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 23, 1)
	initializeNumberSequence(t, ctx, pool, identity, 4)

	five := int64(5)
	six := int64(6)
	first := createNumberOperation(t, ctx, pool, issuanceTestID(4, 435), "number-gap-5", numberOperationIn(23, &five))
	setOperationState(t, ctx, pool, first.ID, "rejected")
	second := createNumberOperation(t, ctx, pool, issuanceTestID(4, 436), "number-gap-6", numberOperationIn(23, &six))
	setOperationState(t, ctx, pool, second.ID, "rejected")
	if _, err := pool.Exec(ctx, `UPDATE invoice_number_sequence SET last_reserved = 6
		WHERE issuer_cuit = $1 AND arca_environment = $2 AND pos_number = $3 AND cbte_type = $4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType); err != nil {
		t.Fatalf("seed last_reserved: %v", err)
	}

	next := createNumberOperation(t, ctx, pool, issuanceTestID(4, 437), "number-gap-next", numberOperationIn(23, nil))
	if number := assignNumber(t, ctx, pool, identity, next.ID); number != 5 {
		t.Fatalf("reused number = %d; want 5", number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 4 || reserved != 6 {
		t.Fatalf("sequence = %d/%d/%v; want 4/6/true", authorized, reserved, ok)
	}
}

func TestPostgresNumberSequenceAssignsAfterInitialize(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 24, 1)
	initializeNumberSequence(t, ctx, pool, identity, 7)

	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 438), "number-after-initialize", numberOperationIn(24, nil))
	if number := assignNumber(t, ctx, pool, identity, operation.ID); number != 8 {
		t.Fatalf("number = %d; want 8", number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 7 || reserved != 8 {
		t.Fatalf("sequence = %d/%d/%v; want 7/8/true", authorized, reserved, ok)
	}
}

func TestPostgresNumberSequenceSynchronizeIsMonotonic(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 25, 1)
	initializeNumberSequence(t, ctx, pool, identity, 7)
	repository := NewNumberSequenceRepository()

	tx := beginTestTx(t, ctx, pool)
	synced, err := repository.Synchronize(ctx, tx, identity, 3)
	if err != nil {
		t.Fatalf("synchronize backwards: %v", err)
	}
	if synced.LastAuthorized != 7 || synced.LastReserved != 7 {
		t.Fatalf("backwards sync = %d/%d; want 7/7", synced.LastAuthorized, synced.LastReserved)
	}
	synced, err = repository.Synchronize(ctx, tx, identity, 9)
	if err != nil {
		t.Fatalf("synchronize forwards: %v", err)
	}
	if synced.LastAuthorized != 9 || synced.LastReserved != 7 {
		t.Fatalf("forwards sync = %d/%d; want 9/7", synced.LastAuthorized, synced.LastReserved)
	}
	synced, err = repository.Synchronize(ctx, tx, identity, 6)
	if err != nil {
		t.Fatalf("synchronize lower: %v", err)
	}
	if synced.LastAuthorized != 9 || synced.LastReserved != 7 {
		t.Fatalf("lower sync = %d/%d; want 9/7", synced.LastAuthorized, synced.LastReserved)
	}
	commitTestTx(t, ctx, tx)

	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 439), "number-monotonic-next", numberOperationIn(25, nil))
	if number := assignNumber(t, ctx, pool, identity, operation.ID); number != 10 {
		t.Fatalf("number after sync = %d; want 10", number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 9 || reserved != 10 {
		t.Fatalf("sequence = %d/%d/%v; want 9/10/true", authorized, reserved, ok)
	}
}

// TestPostgresNumberSequenceSynchronizeSerializesWithAssign locks the sequence
// row with Synchronize, starts a concurrent Assign, and commits the observation
// first. The assignment then reads last_authorized = 5 and reserves 6. The
// effective order is: ARCA observation committed, then assignment. This test
// does not claim that the row lock orders an assignment against an ARCA read
// that is still in flight; the workflow must persist the observation first.
func TestPostgresNumberSequenceSynchronizeSerializesWithAssign(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentity()
	operation := createNumberOperation(t, ctx, pool, issuanceTestID(4, 440), "number-sync-concurrent", nil)
	repository := NewNumberSequenceRepository()

	syncTx := beginTestTx(t, ctx, pool)
	if _, err := repository.Synchronize(ctx, syncTx, identity, 5); err != nil {
		t.Fatalf("hold sequence with synchronize: %v", err)
	}

	type assignResult struct {
		number int64
		err    error
	}
	done := make(chan assignResult, 1)
	go func() {
		number, err := tryAssignNumber(ctx, pool, identity, operation.ID)
		done <- assignResult{number: number, err: err}
	}()

	select {
	case result := <-done:
		t.Fatalf("assignment did not wait for the synchronization: number=%d err=%v", result.number, result.err)
	case <-time.After(300 * time.Millisecond):
	}
	commitTestTx(t, ctx, syncTx)

	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("assignment after synchronization: %v", result.err)
		}
		if result.number != 6 {
			t.Fatalf("assigned number = %d; want 6", result.number)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("assignment did not finish after the synchronization committed")
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 5 || reserved != 6 {
		t.Fatalf("sequence = %d/%d/%v; want 5/6/true", authorized, reserved, ok)
	}
}

func TestPostgresAcquireLeaseReconciliationKeepsExistingNumber(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	identity := numberTestIdentity()
	tx := beginTestTx(t, ctx, pool)
	if _, err := NewNumberSequenceRepository().Synchronize(ctx, tx, identity, 4); err != nil {
		t.Fatalf("synchronize sequence: %v", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE invoice_number_sequence SET last_reserved = 4
		WHERE issuer_cuit = $1 AND arca_environment = $2 AND pos_number = $3 AND cbte_type = $4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType); err != nil {
		t.Fatalf("seed last_reserved: %v", err)
	}
	commitTestTx(t, ctx, tx)

	number := int64(4)
	operation := leaseTestOperation(issuanceTestID(4, 442), "number-lease-reconciliation-numbered")
	operation.State = OperationUncertain
	operation.CbteNumber = &number
	createLeaseOperation(t, ctx, pool, operation)

	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptReconciliation, worker))
	if err != nil {
		t.Fatalf("acquire reconciliation lease: %v", err)
	}
	if result.CbteNumber == nil || *result.CbteNumber != 4 {
		t.Fatalf("reconciliation number = %v; want 4", result.CbteNumber)
	}
	if stored := readOperationNumber(t, ctx, pool, operation.ID); stored == nil || *stored != 4 {
		t.Fatalf("stored number = %v; want 4", stored)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 4 || reserved != 4 {
		t.Fatalf("sequence = %d/%d/%v; want 4/4/true", authorized, reserved, ok)
	}
}

func TestPostgresNumberSequenceBlocksPendingNumberedOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 26, 1)
	initializeNumberSequence(t, ctx, pool, identity, 0)

	first := createNumberOperation(t, ctx, pool, issuanceTestID(4, 443), "number-pending-numbered-1", numberOperationIn(26, nil))
	if number := assignNumber(t, ctx, pool, identity, first.ID); number != 1 {
		t.Fatalf("first number = %d; want 1", number)
	}
	second := createNumberOperation(t, ctx, pool, issuanceTestID(4, 444), "number-pending-numbered-2", numberOperationIn(26, nil))
	_, err := tryAssignNumber(ctx, pool, identity, second.ID)
	assertRepoError(t, err, ErrNumberSequenceBlocked)
	if number := readOperationNumber(t, ctx, pool, first.ID); number == nil || *number != 1 {
		t.Fatalf("pending number was released: %v", number)
	}
	if number := readOperationNumber(t, ctx, pool, second.ID); number != nil {
		t.Fatalf("blocked operation got number %d", *number)
	}
}

func TestPostgresNumberSequenceRejectsIneligibleOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 27, 1)
	initializeNumberSequence(t, ctx, pool, identity, 0)

	numbered := createNumberOperation(t, ctx, pool, issuanceTestID(4, 445), "number-ineligible-numbered", numberOperationIn(27, nil))
	if number := assignNumber(t, ctx, pool, identity, numbered.ID); number != 1 {
		t.Fatalf("number = %d; want 1", number)
	}
	setOperationState(t, ctx, pool, numbered.ID, "authorized")
	_, err := tryAssignNumber(ctx, pool, identity, numbered.ID)
	assertRepoError(t, err, ErrConflict)

	uncertain := createNumberOperation(t, ctx, pool, issuanceTestID(4, 446), "number-ineligible-uncertain", numberOperationIn(27, nil))
	setOperationState(t, ctx, pool, uncertain.ID, "uncertain")
	_, err = tryAssignNumber(ctx, pool, identity, uncertain.ID)
	assertRepoError(t, err, ErrConflict)

	if number := readOperationNumber(t, ctx, pool, numbered.ID); number == nil || *number != 1 {
		t.Fatalf("numbered operation lost its number: %v", number)
	}
	if number := readOperationNumber(t, ctx, pool, uncertain.ID); number != nil {
		t.Fatalf("ineligible operation got number %d", *number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 0 || reserved != 1 {
		t.Fatalf("sequence = %d/%d/%v; want 0/1/true", authorized, reserved, ok)
	}
}

func TestPostgresNumberSequenceRejectsForeignScope(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	identity := numberTestIdentityFor("20123456789", ARCAEnvironmentSandbox, 28, 1)
	initializeNumberSequence(t, ctx, pool, identity, 9)

	foreign := createNumberOperation(t, ctx, pool, issuanceTestID(4, 447), "number-foreign-scope", numberOperationIn(29, nil))
	_, err := tryAssignNumber(ctx, pool, identity, foreign.ID)
	assertRepoError(t, err, ErrConflict)
	if number := readOperationNumber(t, ctx, pool, foreign.ID); number != nil {
		t.Fatalf("foreign operation got number %d", *number)
	}
	if authorized, reserved, ok := readNumberSequenceNumbers(t, ctx, pool, identity); !ok || authorized != 9 || reserved != 9 {
		t.Fatalf("sequence = %d/%d/%v; want 9/9/true", authorized, reserved, ok)
	}
}
