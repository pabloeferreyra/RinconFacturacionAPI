package issuance

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func setupAuthorizeScope(t *testing.T) (context.Context, *pgxpool.Pool, leaseTestWorker) {
	t.Helper()
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	return ctx, pool, worker
}

// acquireAuthorizedLease leases one operation and persists an arca_authorized
// attempt result through UpdateResult.
func acquireAuthorizedLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	worker leaseTestWorker, operationID, key string) AcquiredLease {
	t.Helper()
	operation := leaseTestOperation(operationID, key)
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx,
		newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	finished := time.Now().UTC()
	attempt := acquired.Attempt
	attempt.Status = AttemptARCAAuthorized
	attempt.FinishedAt = &finished
	attempt.ARCAResultCode = stringPtr("A")
	attempt.ARCAResultMessage = stringPtr("approved")
	attempt.ResponseHash = make([]byte, 32)
	tx := beginTestTx(t, ctx, pool)
	if err := NewAttemptRepository().UpdateResult(ctx, tx, attempt); err != nil {
		t.Fatalf("persist authorized attempt: %v", err)
	}
	commitTestTx(t, ctx, tx)

	acquired.Attempt = attempt
	return acquired
}

func newAuthorizeCommand(acquired AcquiredLease, worker leaseTestWorker) AuthorizeInvoiceCommand {
	invoice := newTestInvoice("", acquired.Operation, acquired.Attempt, *acquired.Operation.CbteNumber)
	return AuthorizeInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
		Invoice:                  invoice,
	}
}

// expireProcessingLease moves one lease into the past. The lease protection
// trigger rejects a decreasing heartbeat, so the test disables it for this
// single update. The row still satisfies its CHECK constraints.
func expireProcessingLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string) {
	t.Helper()
	tx := beginTestTx(t, ctx, pool)
	if _, err := tx.Exec(ctx, `ALTER TABLE mk_usage_lease DISABLE TRIGGER mk_usage_lease_protect`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mk_usage_lease
		SET started_at = now() - interval '2 minutes', heartbeat_at = now() - interval '2 minutes'
		WHERE id = $1::uuid`, leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE mk_usage_lease ENABLE TRIGGER mk_usage_lease_protect`); err != nil {
		t.Fatal(err)
	}
	commitTestTx(t, ctx, tx)
}

func countAuthorizedAuditEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operationID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mk_audit_event
		WHERE operation_id = $1::uuid AND event_type = 'invoice_authorized'`, operationID).Scan(&count); err != nil {
		t.Fatalf("count authorization events: %v", err)
	}
	return count
}

func TestPostgresAuthorizeInvoiceLifecycle(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 100), "authorize-lifecycle")

	result, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, newAuthorizeCommand(acquired, worker))
	if err != nil {
		t.Fatalf("authorize invoice: %v", err)
	}
	if result.Operation.State != OperationAuthorized || result.Operation.FinishedAt == nil {
		t.Fatalf("unexpected operation: %+v", result.Operation)
	}
	if result.Operation.ProcessingLeaseID != nil || result.Operation.ProcessingFenceGeneration != nil {
		t.Fatalf("operation kept the lease identity: %+v", result.Operation)
	}
	if !validUUID(result.Invoice.ID) {
		t.Fatalf("service did not generate the invoice id: %s", result.Invoice.ID)
	}

	var storedState string
	var storedLease *string
	var invoiceCount, auditCount int
	if err := pool.QueryRow(ctx, `SELECT state, processing_lease_id::text FROM invoice_operation
		WHERE id = $1::uuid`, acquired.Operation.ID).Scan(&storedState, &storedLease); err != nil {
		t.Fatal(err)
	}
	if storedState != "authorized" || storedLease != nil {
		t.Fatalf("stored operation = %s, lease = %v", storedState, storedLease)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice WHERE operation_id = $1::uuid`,
		acquired.Operation.ID).Scan(&invoiceCount); err != nil {
		t.Fatal(err)
	}
	if invoiceCount != 1 {
		t.Fatalf("invoices = %d; want 1", invoiceCount)
	}
	auditCount = countAuthorizedAuditEvents(t, ctx, pool, acquired.Operation.ID)
	if auditCount != 1 {
		t.Fatalf("authorization audit events = %d; want 1", auditCount)
	}

	// A second authorization cannot move the finished operation again.
	_, err = NewAuthorizeInvoiceService(pool).Authorize(ctx, newAuthorizeCommand(acquired, worker))
	assertRepoError(t, err, ErrOperationNotProcessable)
}

func TestPostgresAuthorizeInvoiceRequiresAuthorizedAttempt(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	operation := leaseTestOperation(issuanceTestID(4, 101), "authorize-attempt-status")
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx,
		newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	// The attempt is still started, so an invoice must be rejected.
	_, err = NewAuthorizeInvoiceService(pool).Authorize(ctx, newAuthorizeCommand(acquired, worker))
	assertRepoError(t, err, ErrInvoiceNotAuthorized)

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "processing" || row.LeaseID == nil || *row.LeaseID != acquired.LeaseID {
		t.Fatalf("rejected authorization changed the operation: %+v", row)
	}
	var invoiceCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice WHERE operation_id = $1::uuid`,
		operation.ID).Scan(&invoiceCount); err != nil {
		t.Fatal(err)
	}
	if invoiceCount != 0 {
		t.Fatalf("invoices = %d; want 0", invoiceCount)
	}
	if count := countAuthorizedAuditEvents(t, ctx, pool, operation.ID); count != 0 {
		t.Fatalf("authorization audit events = %d; want 0", count)
	}
}

func TestPostgresAuthorizeInvoiceRollsBackOnInvoiceFailure(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	operations := NewOperationRepository()
	attempts := NewAttemptRepository()
	invoices := NewInvoiceRepository()

	// Another authorized operation already holds the fiscal identity.
	otherOperation, otherAttempt := createAuthorizedPair(t, ctx, pool, operations, attempts,
		issuanceTestID(4, 120), issuanceTestID(5, 120), "authorize-duplicate-identity", 1)
	occupied := newTestInvoice(issuanceTestID(6, 120), otherOperation, otherAttempt, 1)
	tx := beginTestTx(t, ctx, pool)
	if err := invoices.Create(ctx, tx, occupied); err != nil {
		t.Fatalf("seed occupied invoice: %v", err)
	}
	commitTestTx(t, ctx, tx)

	acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 102), "authorize-rollback")
	command := newAuthorizeCommand(acquired, worker)
	if command.Invoice.CbteNumber != 1 {
		t.Fatalf("unexpected reserved number: %d", command.Invoice.CbteNumber)
	}
	_, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, command)
	assertRepoError(t, err, ErrConflict)

	row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
	if row.State != "processing" || row.LeaseID == nil || *row.LeaseID != acquired.LeaseID {
		t.Fatalf("failed invoice changed the operation: %+v", row)
	}
	var invoiceCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice WHERE operation_id = $1::uuid`,
		acquired.Operation.ID).Scan(&invoiceCount); err != nil {
		t.Fatal(err)
	}
	if invoiceCount != 0 {
		t.Fatalf("invoices = %d; want 0", invoiceCount)
	}
	if count := countAuthorizedAuditEvents(t, ctx, pool, acquired.Operation.ID); count != 0 {
		t.Fatalf("authorization audit events = %d; want 0", count)
	}
}

func TestPostgresAuthorizeInvoiceRejectsLeaseFailures(t *testing.T) {
	t.Run("expired lease", func(t *testing.T) {
		ctx, pool, worker := setupAuthorizeScope(t)
		acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 103), "authorize-expired")
		expireProcessingLease(t, ctx, pool, acquired.LeaseID)
		_, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, newAuthorizeCommand(acquired, worker))
		assertRepoError(t, err, ErrLeaseExpired)
	})
	t.Run("stale fence", func(t *testing.T) {
		ctx, pool, worker := setupAuthorizeScope(t)
		acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 104), "authorize-fence")
		command := newAuthorizeCommand(acquired, worker)
		command.OperationFenceGeneration = acquired.OperationFenceGeneration + 1
		_, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, command)
		assertRepoError(t, err, ErrStaleFencing)
	})
	t.Run("foreign worker", func(t *testing.T) {
		ctx, pool, worker := setupAuthorizeScope(t)
		acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 105), "authorize-worker")
		command := newAuthorizeCommand(acquired, worker)
		command.WorkerID = "other-worker"
		_, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, command)
		assertRepoError(t, err, ErrInvalidLease)
	})
}

func TestPostgresUpdateResultAfterFinishFencedIsLate(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	operation := leaseTestOperation(issuanceTestID(4, 106), "late-result")
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx,
		newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	tx := beginTestTx(t, ctx, pool)
	if err := NewOperationRepository().FinishFenced(ctx, tx, operation.ID, acquired.LeaseID,
		acquired.OperationFenceGeneration, OperationRejected, nil, nil); err != nil {
		t.Fatalf("finish fenced: %v", err)
	}
	commitTestTx(t, ctx, tx)

	finished := time.Now().UTC()
	late := acquired.Attempt
	late.Status = AttemptARCAAuthorized
	late.FinishedAt = &finished
	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, NewAttemptRepository().UpdateResult(ctx, tx, late), ErrAttemptFinished)
	rollbackTestTx(t, ctx, tx)

	var state, status string
	if err := pool.QueryRow(ctx, `SELECT o.state, a.status FROM invoice_operation o
		JOIN issuance_attempt a ON a.operation_id = o.id
		WHERE o.id = $1::uuid`, operation.ID).Scan(&state, &status); err != nil {
		t.Fatal(err)
	}
	if state != "rejected" || status != "started" {
		t.Fatalf("late result changed rows: state=%s attempt=%s", state, status)
	}
}

func TestPostgresFinishFencedRejectsLateAuthorization(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	operation := leaseTestOperation(issuanceTestID(4, 107), "late-authorization")
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx,
		newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	finished := time.Now().UTC()
	result := acquired.Attempt
	result.Status = AttemptTransportFailed
	result.FinishedAt = &finished
	tx := beginTestTx(t, ctx, pool)
	if err := NewAttemptRepository().UpdateResult(ctx, tx, result); err != nil {
		t.Fatalf("update result: %v", err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	if err := NewOperationRepository().FinishFenced(ctx, tx, operation.ID, acquired.LeaseID,
		acquired.OperationFenceGeneration, OperationRejected, nil, nil); err != nil {
		t.Fatalf("finish after result: %v", err)
	}
	commitTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, NewOperationRepository().FinishFenced(ctx, tx, operation.ID, acquired.LeaseID,
		acquired.OperationFenceGeneration, OperationAuthorized, nil, nil), ErrLeaseNotRecoverable)
	rollbackTestTx(t, ctx, tx)
}

func TestPostgresUpdateResultRacesWithFinishFenced(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	operation := leaseTestOperation(issuanceTestID(4, 108), "result-finish-race")
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx,
		newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}

	finished := time.Now().UTC()
	result := acquired.Attempt
	result.Status = AttemptTransportFailed
	result.FinishedAt = &finished

	var wg sync.WaitGroup
	var resultErr, finishErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		tx, err := pool.Begin(ctx)
		if err != nil {
			resultErr = err
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := NewAttemptRepository().UpdateResult(ctx, tx, result); err != nil {
			resultErr = err
			return
		}
		resultErr = tx.Commit(ctx)
	}()
	go func() {
		defer wg.Done()
		tx, err := pool.Begin(ctx)
		if err != nil {
			finishErr = err
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := NewOperationRepository().FinishFenced(ctx, tx, operation.ID, acquired.LeaseID,
			acquired.OperationFenceGeneration, OperationRejected, nil, nil); err != nil {
			finishErr = err
			return
		}
		finishErr = tx.Commit(ctx)
	}()
	wg.Wait()

	if finishErr != nil {
		t.Fatalf("finish fenced in race: %v", finishErr)
	}
	if resultErr != nil && !errors.Is(resultErr, ErrAttemptFinished) {
		t.Fatalf("unexpected result error in race: %v", resultErr)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM invoice_operation WHERE id = $1::uuid`,
		operation.ID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "rejected" {
		t.Fatalf("operation state after race = %s; want rejected", state)
	}
}

func TestPostgresAuthorizeInvoiceSerializesWithOperationLock(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 109), "authorize-lock-order")
	command := newAuthorizeCommand(acquired, worker)

	blockingTx := beginTestTx(t, ctx, pool)
	if _, err := blockingTx.Exec(ctx, `SELECT id FROM invoice_operation WHERE id = $1::uuid FOR UPDATE`,
		acquired.Operation.ID); err != nil {
		t.Fatal(err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	_, err := NewAuthorizeInvoiceService(pool).Authorize(waitCtx, command)
	if err == nil {
		t.Fatal("authorization did not wait for the operation lock")
	}
	rollbackTestTx(t, ctx, blockingTx)

	if _, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, command); err != nil {
		t.Fatalf("authorization after lock release: %v", err)
	}
}

func TestPostgresAuthorizeRacesWithLeaseRecovery(t *testing.T) {
	ctx, pool, worker := setupAuthorizeScope(t)
	acquired := acquireAuthorizedLease(t, ctx, pool, worker, issuanceTestID(4, 110), "authorize-recovery-race")
	command := newAuthorizeCommand(acquired, worker)

	var wg sync.WaitGroup
	var authorizeErr, recoveryErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, authorizeErr = NewAuthorizeInvoiceService(pool).Authorize(ctx, command)
	}()
	go func() {
		defer wg.Done()
		_, recoveryErr = NewRecoverLeaseService(pool).RecoverLease(ctx, RecoverLeaseCommand{
			OperationID:              acquired.Operation.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
	}()
	wg.Wait()

	if authorizeErr != nil {
		t.Fatalf("authorization in recovery race: %v", authorizeErr)
	}
	if recoveryErr != nil && !errors.Is(recoveryErr, ErrLeaseNotRecoverable) {
		t.Fatalf("unexpected recovery error: %v", recoveryErr)
	}
	row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
	if row.State != "authorized" || row.LeaseID != nil {
		t.Fatalf("operation after race: %+v", row)
	}
}
