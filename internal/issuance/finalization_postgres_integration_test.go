package issuance

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func setupFinalizationScope(t *testing.T) (context.Context, *pgxpool.Pool, leaseTestWorker) {
	t.Helper()
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	return ctx, pool, worker
}

func acquireStartedLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, worker leaseTestWorker, opID, key string) AcquiredLease {
	t.Helper()
	operation := leaseTestOperation(opID, key)
	createLeaseOperation(t, ctx, pool, operation)
	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	return acquired
}

func countLeaseResolved(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operationID string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid AND event_type = 'lease_resolved'`, operationID).Scan(&count); err != nil {
		t.Fatalf("count lease_resolved: %v", err)
	}
	return count
}

func TestPostgresRejectInvoiceLifecycle(t *testing.T) {
	ctx, pool, worker := setupFinalizationScope(t)
	acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 200), "reject-lifecycle")

	_, err := NewRejectInvoiceService(pool).Reject(ctx, RejectInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
		ARCAResultCode:           "R",
		ARCAResultMessage:        "rejected",
		ResponseHash:             make([]byte, 32),
	})
	if err != nil {
		t.Fatalf("reject: %v", err)
	}

	row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
	if row.State != "rejected" || row.LeaseID != nil {
		t.Fatalf("operation not rejected: %+v", row)
	}
	var attemptStatus string
	var finishedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT status, finished_at FROM issuance_attempt WHERE id = $1::uuid`, acquired.Attempt.ID).Scan(&attemptStatus, &finishedAt); err != nil {
		t.Fatal(err)
	}
	if attemptStatus != "arca_rejected" || finishedAt == nil {
		t.Fatalf("attempt = %s, finished=%v", attemptStatus, finishedAt)
	}
	var leaseState string
	var leaseFinished *time.Time
	if err := pool.QueryRow(ctx, `SELECT state, finished_at FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState, &leaseFinished); err != nil {
		t.Fatal(err)
	}
	if leaseState != "aborted" || leaseFinished == nil {
		t.Fatalf("lease = %s, finished=%v", leaseState, leaseFinished)
	}
	if countLeaseResolved(t, ctx, pool, acquired.Operation.ID) != 1 {
		t.Fatal("missing lease_resolved audit")
	}
	var invoiceCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice WHERE operation_id = $1::uuid`, acquired.Operation.ID).Scan(&invoiceCount); err != nil {
		t.Fatal(err)
	}
	if invoiceCount != 0 {
		t.Fatalf("invoices = %d; want 0", invoiceCount)
	}
}

func TestPostgresUncertainInvoiceLifecycle(t *testing.T) {
	ctx, pool, worker := setupFinalizationScope(t)
	acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 201), "uncertain-lifecycle")

	_, err := NewUncertainInvoiceService(pool).FinalizeUncertain(ctx, UncertainInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
	})
	if err != nil {
		t.Fatalf("uncertain: %v", err)
	}

	row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
	if row.State != "uncertain" || row.LeaseID != nil {
		t.Fatalf("operation not uncertain: %+v", row)
	}
	var attemptStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM issuance_attempt WHERE id = $1::uuid`, acquired.Attempt.ID).Scan(&attemptStatus); err != nil {
		t.Fatal(err)
	}
	if attemptStatus != "uncertain" {
		t.Fatalf("attempt = %s", attemptStatus)
	}
	var leaseState string
	if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
		t.Fatal(err)
	}
	if leaseState != "aborted" {
		t.Fatalf("lease = %s", leaseState)
	}
	if countLeaseResolved(t, ctx, pool, acquired.Operation.ID) != 1 {
		t.Fatal("missing lease_resolved audit")
	}
}

func TestPostgresTransportFailedLifecycle(t *testing.T) {
	ctx, pool, worker := setupFinalizationScope(t)
	acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 202), "transport-lifecycle")

	_, err := NewTransportFailedService(pool).FinalizeTransportFailed(ctx, TransportFailedCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
		ErrorCode:                "timeout",
		ErrorMessage:             "transport timed out",
	})
	if err != nil {
		t.Fatalf("transport failed: %v", err)
	}

	row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
	if row.State != "pending" || row.LeaseID != nil {
		t.Fatalf("operation not pending: %+v", row)
	}
	var cbte *int64
	if err := pool.QueryRow(ctx, `SELECT cbte_number FROM invoice_operation WHERE id = $1::uuid`, acquired.Operation.ID).Scan(&cbte); err != nil {
		t.Fatal(err)
	}
	if cbte == nil {
		t.Fatal("fiscal number was not preserved")
	}
	var attemptStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM issuance_attempt WHERE id = $1::uuid`, acquired.Attempt.ID).Scan(&attemptStatus); err != nil {
		t.Fatal(err)
	}
	if attemptStatus != "transport_failed" {
		t.Fatalf("attempt = %s", attemptStatus)
	}
	var leaseState string
	if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
		t.Fatal(err)
	}
	if leaseState != "aborted" {
		t.Fatalf("lease = %s", leaseState)
	}
	if countLeaseResolved(t, ctx, pool, acquired.Operation.ID) != 1 {
		t.Fatal("missing lease_resolved audit")
	}
}

func TestPostgresFinalizationFencing(t *testing.T) {
	t.Run("expired lease reject", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 203), "fence-expired")
		expireProcessingLease(t, ctx, pool, acquired.LeaseID)
		_, err := NewRejectInvoiceService(pool).Reject(ctx, RejectInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("stale fence uncertain", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 204), "fence-stale")
		_, err := NewUncertainInvoiceService(pool).FinalizeUncertain(ctx, UncertainInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration + 1,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("foreign worker transport", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 205), "fence-worker")
		_, err := NewTransportFailedService(pool).FinalizeTransportFailed(ctx, TransportFailedCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 "other-worker",
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestPostgresFinalizationRollback(t *testing.T) {
	fixedAuditID := issuanceTestID(11, 999)
	seedAuditRow := func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO mk_audit_event
			(id, event_type, occurred_at, actor_type, actor_id, crypto_environment,
			 mk_version, result)
			VALUES ($1::uuid, 'mk_created', now(), 'automated', $2::uuid, 'test', 1, 'success')`,
			fixedAuditID, issuanceTestID(1, 1)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("authorize", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 210), "rb-auth")
		finished := time.Now().UTC()
		attempt := acquired.Attempt
		attempt.Status = AttemptARCAAuthorized
		attempt.FinishedAt = &finished
		attempt.ARCAResultCode = stringPtr("A")
		attempt.ResponseHash = make([]byte, 32)
		tx := beginTestTx(t, ctx, pool)
		if err := NewAttemptRepository().UpdateResult(ctx, tx, attempt); err != nil {
			t.Fatal(err)
		}
		commitTestTx(t, ctx, tx)
		acquired.Attempt = attempt
		seedAuditRow(t, ctx, pool)
		svc := NewAuthorizeInvoiceService(pool)
		svc.newID = func() (string, error) { return fixedAuditID, nil }
		invoice := newTestInvoice("", acquired.Operation, acquired.Attempt, *acquired.Operation.CbteNumber)
		_, err := svc.Authorize(ctx, AuthorizeInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
			Invoice:                  invoice,
		})
		if err == nil {
			t.Fatal("expected error")
		}
		row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
		if row.State != "processing" {
			t.Fatalf("operation state = %s; want processing", row.State)
		}
		var invoiceCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice WHERE operation_id = $1::uuid`, acquired.Operation.ID).Scan(&invoiceCount); err != nil {
			t.Fatal(err)
		}
		if invoiceCount != 0 {
			t.Fatalf("invoices = %d; want 0", invoiceCount)
		}
		var leaseState string
		if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
			t.Fatal(err)
		}
		if leaseState != "open" {
			t.Fatalf("lease = %s; want open", leaseState)
		}
	})

	t.Run("reject", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 211), "rb-reject")
		seedAuditRow(t, ctx, pool)
		svc := NewRejectInvoiceService(pool)
		svc.newID = func() (string, error) { return fixedAuditID, nil }
		_, err := svc.Reject(ctx, RejectInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
		row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
		if row.State != "processing" {
			t.Fatalf("operation state = %s; want processing", row.State)
		}
		var leaseState string
		if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
			t.Fatal(err)
		}
		if leaseState != "open" {
			t.Fatalf("lease = %s; want open", leaseState)
		}
	})

	t.Run("uncertain", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 212), "rb-uncertain")
		seedAuditRow(t, ctx, pool)
		svc := NewUncertainInvoiceService(pool)
		svc.newID = func() (string, error) { return fixedAuditID, nil }
		_, err := svc.FinalizeUncertain(ctx, UncertainInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
		row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
		if row.State != "processing" {
			t.Fatalf("operation state = %s; want processing", row.State)
		}
		var leaseState string
		if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
			t.Fatal(err)
		}
		if leaseState != "open" {
			t.Fatalf("lease = %s; want open", leaseState)
		}
	})

	t.Run("transport", func(t *testing.T) {
		ctx, pool, worker := setupFinalizationScope(t)
		acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 213), "rb-transport")
		seedAuditRow(t, ctx, pool)
		svc := NewTransportFailedService(pool)
		svc.newID = func() (string, error) { return fixedAuditID, nil }
		_, err := svc.FinalizeTransportFailed(ctx, TransportFailedCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         worker.InstanceID,
			WorkerID:                 worker.WorkerID,
			ProcessEpoch:             worker.ProcessEpoch,
		})
		if err == nil {
			t.Fatal("expected error")
		}
		row := readLeaseOperation(t, ctx, pool, acquired.Operation.ID)
		if row.State != "processing" {
			t.Fatalf("operation state = %s; want processing", row.State)
		}
		var leaseState string
		if err := pool.QueryRow(ctx, `SELECT state FROM mk_usage_lease WHERE id = $1::uuid`, acquired.LeaseID).Scan(&leaseState); err != nil {
			t.Fatal(err)
		}
		if leaseState != "open" {
			t.Fatalf("lease = %s; want open", leaseState)
		}
	})
}

func TestPostgresAuthorizationInvoiceLifecycleFinalization(t *testing.T) {
	ctx, pool, worker := setupFinalizationScope(t)
	acquired := acquireStartedLease(t, ctx, pool, worker, issuanceTestID(4, 206), "auth-finalization")
	// persist authorized attempt result inside Authorize
	finished := time.Now().UTC()
	attempt := acquired.Attempt
	attempt.Status = AttemptARCAAuthorized
	attempt.FinishedAt = &finished
	attempt.ARCAResultCode = stringPtr("A")
	attempt.ResponseHash = make([]byte, 32)
	tx := beginTestTx(t, ctx, pool)
	if err := NewAttemptRepository().UpdateResult(ctx, tx, attempt); err != nil {
		t.Fatalf("update result: %v", err)
	}
	commitTestTx(t, ctx, tx)
	acquired.Attempt = attempt

	invoice := newTestInvoice("", acquired.Operation, acquired.Attempt, *acquired.Operation.CbteNumber)
	result, err := NewAuthorizeInvoiceService(pool).Authorize(ctx, AuthorizeInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
		Invoice:                  invoice,
	})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if result.Operation.State != OperationAuthorized {
		t.Fatalf("state = %s", result.Operation.State)
	}
	if countLeaseResolved(t, ctx, pool, acquired.Operation.ID) != 1 {
		t.Fatal("missing lease_resolved audit")
	}
}
