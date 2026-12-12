package issuance

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

const leaseTestCryptoEnvironment = "test"

type leaseTestWorker struct {
	InstanceID   string
	WorkerID     string
	ProcessEpoch string
}

func leaseTestOperation(id, key string) Operation {
	operation := newTestOperation(id, key)
	operation.FiscalCredentialID = issuanceTestID(3, 3)
	return operation
}

func seedLeaseMK(t *testing.T, ctx context.Context, pool *pgxpool.Pool, mkVersion int64, state string, fence int64) {
	t.Helper()
	seedLeaseMKInEnvironment(t, ctx, pool, leaseTestCryptoEnvironment, mkVersion, state, fence)
}

func seedLeaseMKInEnvironment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, environment string, mkVersion int64, state string, fence int64) {
	t.Helper()
	_, err := pool.Exec(ctx, `INSERT INTO mk_lifecycle
		(crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, $2, $3, $4::numeric)
		ON CONFLICT (crypto_environment, mk_version) DO NOTHING`,
		environment, mkVersion, state, fence)
	if err != nil {
		t.Fatalf("seed mk: %v", err)
	}
}

func seedLeaseWorker(t *testing.T, ctx context.Context, pool *pgxpool.Pool, number int) leaseTestWorker {
	t.Helper()
	worker := leaseTestWorker{
		InstanceID:   issuanceTestID(7, number),
		WorkerID:     fmt.Sprintf("worker-%d", number),
		ProcessEpoch: issuanceTestID(8, number),
	}
	_, err := pool.Exec(ctx, `INSERT INTO worker_instance
		(id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ($1::uuid, $2, $3::uuid, 'task', 'node', $4)
		ON CONFLICT (id) DO NOTHING`,
		worker.InstanceID, worker.WorkerID, worker.ProcessEpoch, testDate)
	if err != nil {
		t.Fatalf("seed worker: %v", err)
	}
	return worker
}

func seedLeaseAccess(t *testing.T, ctx context.Context, pool *pgxpool.Pool, worker leaseTestWorker, mkVersion int64, state string) {
	t.Helper()
	seedLeaseAccessInEnvironment(t, ctx, pool, leaseTestCryptoEnvironment, worker, mkVersion, state)
}

func seedLeaseAccessInEnvironment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, environment string, worker leaseTestWorker, mkVersion int64, state string) {
	t.Helper()
	revokedAt := "NULL"
	if state == "revoked" {
		revokedAt = "now()"
	}
	_, err := pool.Exec(ctx, `INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
		 state, granted_at, revoked_at)
		VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7, `+revokedAt+`)
		ON CONFLICT (worker_instance_id, crypto_environment, mk_version) DO NOTHING`,
		worker.InstanceID, worker.WorkerID, worker.ProcessEpoch,
		environment, mkVersion, state, testDate)
	if err != nil {
		t.Fatalf("seed access: %v", err)
	}
}

func seedLeaseWrapper(t *testing.T, ctx context.Context, pool *pgxpool.Pool, credentialID string, mkVersion int64, nonceByte byte) {
	t.Helper()
	nonce := make([]byte, 12)
	nonce[0] = nonceByte
	_, err := pool.Exec(ctx, `INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, 1, $2, $3, $4, $5, 1, $6, 'active')`,
		credentialID, mkVersion, leaseTestCryptoEnvironment,
		make([]byte, 48), nonce, []byte{0x01})
	if err != nil {
		t.Fatalf("seed wrapper: %v", err)
	}
}

func newLeaseTestService(pool *pgxpool.Pool) *AcquireLeaseService {
	return NewAcquireLeaseService(pool)
}

func newLeaseCommand(operationID string, kind AttemptKind, worker leaseTestWorker) AcquireLeaseCommand {
	return AcquireLeaseCommand{
		OperationID:      operationID,
		AttemptKind:      kind,
		WorkerInstanceID: worker.InstanceID,
		WorkerID:         worker.WorkerID,
		ProcessEpoch:     worker.ProcessEpoch,
	}
}

func createLeaseOperation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operation Operation) {
	t.Helper()
	createTestOperation(t, ctx, pool, NewOperationRepository(), operation)
}

func leaseCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatalf("count query: %v", err)
	}
	return count
}

type leaseOperationRow struct {
	State      string
	Fence      int64
	LeaseID    *string
	LeaseFence *int64
}

func readLeaseOperation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operationID string) leaseOperationRow {
	t.Helper()
	var row leaseOperationRow
	if err := pool.QueryRow(ctx, `SELECT state, fence_generation,
		processing_lease_id::text, processing_fence_generation
		FROM invoice_operation WHERE id = $1::uuid`, operationID).Scan(
		&row.State, &row.Fence, &row.LeaseID, &row.LeaseFence); err != nil {
		t.Fatalf("read operation: %v", err)
	}
	return row
}

func TestPostgresAcquireLeaseIssuance(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 50), "lease-issuance")
	createLeaseOperation(t, ctx, pool, operation)

	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	if result.Operation.ID != operation.ID || result.Operation.State != OperationProcessing {
		t.Fatalf("unexpected operation result: %+v", result.Operation)
	}
	if result.Operation.FenceGeneration != 1 || result.OperationFenceGeneration != 1 {
		t.Fatalf("unexpected fence: operation=%d lease=%d", result.Operation.FenceGeneration, result.OperationFenceGeneration)
	}
	if result.Operation.ProcessingLeaseID == nil || *result.Operation.ProcessingLeaseID != result.LeaseID {
		t.Fatalf("operation does not reference the lease: %+v", result.Operation.ProcessingLeaseID)
	}
	if result.Operation.StartedProcessingAt == nil || result.Operation.UpdatedAt.IsZero() {
		t.Fatal("operation timestamps were not set by PostgreSQL")
	}
	if result.MKVersion != 1 || result.CryptoEnvironment != leaseTestCryptoEnvironment ||
		result.CredentialVersion != 1 || result.DEKVersion != 1 {
		t.Fatalf("unexpected material: %+v", result)
	}
	if result.Attempt.AttemptNumber != 1 || result.Attempt.Status != AttemptStarted ||
		result.Attempt.AttemptKind != AttemptIssuance || result.Attempt.FinishedAt != nil {
		t.Fatalf("unexpected attempt: %+v", result.Attempt)
	}
	if result.Attempt.ProcessingLeaseID == nil || *result.Attempt.ProcessingLeaseID != result.LeaseID ||
		result.Attempt.OperationFenceGeneration == nil || *result.Attempt.OperationFenceGeneration != 1 {
		t.Fatalf("attempt has no provenance: %+v", result.Attempt)
	}

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "processing" || row.Fence != 1 || row.LeaseID == nil || *row.LeaseID != result.LeaseID {
		t.Fatalf("unexpected stored operation: %+v", row)
	}

	var leaseState, leaseFence, leaseOperationFence string
	if err := pool.QueryRow(ctx, `SELECT state, fence_generation::text, operation_fence_generation
		FROM mk_usage_lease WHERE id = $1::uuid`, result.LeaseID).Scan(
		&leaseState, &leaseFence, &leaseOperationFence); err != nil {
		t.Fatalf("read lease: %v", err)
	}
	if leaseState != "open" || leaseFence != "5" || leaseOperationFence != "1" {
		t.Fatalf("unexpected lease: state=%s fence=%s operation_fence=%s", leaseState, leaseFence, leaseOperationFence)
	}

	storedAttempt, err := readStoredAttempt(t, ctx, pool, operation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedAttempt.ProcessingLeaseID == nil || *storedAttempt.ProcessingLeaseID != result.LeaseID ||
		storedAttempt.OperationFenceGeneration == nil || *storedAttempt.OperationFenceGeneration != 1 {
		t.Fatalf("stored attempt has no provenance: %+v", storedAttempt)
	}

	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid AND event_type = 'lease_started'`,
		operation.ID); count != 1 {
		t.Fatalf("lease_started events = %d; want 1", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE lease_id = $1::uuid AND operation_id = $2::uuid
		  AND worker_instance_id = $3::uuid AND mk_version = 1 AND result = 'success'`,
		result.LeaseID, operation.ID, worker.InstanceID); count != 1 {
		t.Fatalf("audit references do not match the lease: %d", count)
	}
}

func readStoredAttempt(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operationID string) (Attempt, error) {
	t.Helper()
	tx := beginTestTx(t, ctx, pool)
	defer rollbackTestTx(t, ctx, tx)
	attempts, err := NewAttemptRepository().ListByOperation(ctx, tx, operationID)
	if err != nil {
		return Attempt{}, err
	}
	if len(attempts) != 1 {
		t.Fatalf("attempts = %d; want 1", len(attempts))
	}
	return attempts[0], nil
}

func TestPostgresAcquireLeaseReconciliation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 51), "lease-reconciliation")
	operation.State = OperationUncertain
	createLeaseOperation(t, ctx, pool, operation)

	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptReconciliation, worker))
	if err != nil {
		t.Fatalf("acquire reconciliation lease: %v", err)
	}
	if result.Operation.State != OperationProcessing || result.Operation.FenceGeneration != 1 {
		t.Fatalf("unexpected operation: %+v", result.Operation)
	}
	if result.Attempt.AttemptKind != AttemptReconciliation || result.Attempt.AttemptNumber != 1 {
		t.Fatalf("unexpected attempt: %+v", result.Attempt)
	}
	if result.Attempt.ProcessingLeaseID == nil || *result.Attempt.ProcessingLeaseID != result.LeaseID {
		t.Fatalf("attempt has no provenance: %+v", result.Attempt)
	}
}

func TestPostgresAcquireLeaseFenceIncrements(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	service := newLeaseTestService(pool)

	first := leaseTestOperation(issuanceTestID(4, 52), "lease-fence-1")
	createLeaseOperation(t, ctx, pool, first)
	result, err := service.AcquireLease(ctx, newLeaseCommand(first.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatal(err)
	}
	if result.Operation.FenceGeneration != 1 {
		t.Fatalf("first fence = %d; want 1", result.Operation.FenceGeneration)
	}

	second := leaseTestOperation(issuanceTestID(4, 53), "lease-fence-2")
	second.PosNumber = 2
	second.FenceGeneration = 7
	createLeaseOperation(t, ctx, pool, second)
	result, err = service.AcquireLease(ctx, newLeaseCommand(second.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatal(err)
	}
	if result.Operation.FenceGeneration != 8 || result.OperationFenceGeneration != 8 {
		t.Fatalf("second fence = %d/%d; want 8", result.Operation.FenceGeneration, result.OperationFenceGeneration)
	}
}

func TestPostgresAcquireLeaseRejectsStateKindCombinations(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	service := newLeaseTestService(pool)

	pending := leaseTestOperation(issuanceTestID(4, 54), "lease-state-pending")
	createLeaseOperation(t, ctx, pool, pending)
	_, err := service.AcquireLease(ctx, newLeaseCommand(pending.ID, AttemptReconciliation, worker))
	assertRepoError(t, err, ErrOperationNotProcessable)

	uncertain := leaseTestOperation(issuanceTestID(4, 55), "lease-state-uncertain")
	uncertain.State = OperationUncertain
	createLeaseOperation(t, ctx, pool, uncertain)
	_, err = service.AcquireLease(ctx, newLeaseCommand(uncertain.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrOperationNotProcessable)

	if _, err := service.AcquireLease(ctx, newLeaseCommand(pending.ID, AttemptIssuance, worker)); err != nil {
		t.Fatalf("first acquisition: %v", err)
	}
	_, err = service.AcquireLease(ctx, newLeaseCommand(pending.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrOperationNotProcessable)

	invalidKind := newLeaseCommand(pending.ID, AttemptKind("unknown"), worker)
	_, err = service.AcquireLease(ctx, invalidKind)
	assertRepoError(t, err, ErrValidation)

	invalidWorker := newLeaseCommand(pending.ID, AttemptIssuance, leaseTestWorker{InstanceID: "bad"})
	_, err = service.AcquireLease(ctx, invalidWorker)
	assertRepoError(t, err, ErrInvalidWorker)

	if row := readLeaseOperation(t, ctx, pool, uncertain.ID); row.State != "uncertain" || row.Fence != 0 {
		t.Fatalf("rejected operation changed: %+v", row)
	}
}

func TestPostgresAcquireLeaseRejectsCredential(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	service := newLeaseTestService(pool)

	disabled := leaseTestOperation(issuanceTestID(4, 56), "lease-credential-disabled")
	createLeaseOperation(t, ctx, pool, disabled)
	if _, err := pool.Exec(ctx, `UPDATE fiscal_credential SET state = 'disabled' WHERE id = $1::uuid`,
		issuanceTestID(3, 3)); err != nil {
		t.Fatal(err)
	}
	_, err := service.AcquireLease(ctx, newLeaseCommand(disabled.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrInvalidFiscalCredential)
	assertLeaseUntouched(t, ctx, pool, disabled.ID)

	if _, err := pool.Exec(ctx, `UPDATE fiscal_credential SET state = 'active' WHERE id = $1::uuid`,
		issuanceTestID(3, 3)); err != nil {
		t.Fatal(err)
	}

	quarantined := leaseTestOperation(issuanceTestID(4, 57), "lease-credential-quarantined")
	createLeaseOperation(t, ctx, pool, quarantined)
	if _, err := pool.Exec(ctx, `UPDATE credential_version SET state = 'quarantined'
		WHERE credential_id = $1::uuid AND version = 1`, issuanceTestID(3, 3)); err != nil {
		t.Fatal(err)
	}
	_, err = service.AcquireLease(ctx, newLeaseCommand(quarantined.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrInvalidFiscalCredential)
	assertLeaseUntouched(t, ctx, pool, quarantined.ID)
}

func assertLeaseUntouched(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operationID string) {
	t.Helper()
	row := readLeaseOperation(t, ctx, pool, operationID)
	if row.State == "processing" || row.Fence != 0 || row.LeaseID != nil || row.LeaseFence != nil {
		t.Fatalf("operation was modified: %+v", row)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_usage_lease WHERE operation_id = $1::uuid`, operationID); count != 0 {
		t.Fatalf("orphan leases = %d", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM issuance_attempt WHERE operation_id = $1::uuid`, operationID); count != 0 {
		t.Fatalf("orphan attempts = %d", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid`, operationID); count != 0 {
		t.Fatalf("orphan audit events = %d", count)
	}
}

func TestPostgresAcquireLeaseRejectsMissingWrapper(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")

	operation := leaseTestOperation(issuanceTestID(4, 58), "lease-no-wrapper")
	createLeaseOperation(t, ctx, pool, operation)

	_, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrWrapperUnavailable)
	assertLeaseUntouched(t, ctx, pool, operation.ID)
}

func TestPostgresLeaseAdmissionRejectsWrapperFromOtherEnvironment(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	seedLeaseMKInEnvironment(t, ctx, pool, "production", 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseAccessInEnvironment(t, ctx, pool, "production", worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	tx := beginTestTx(t, ctx, pool)
	defer rollbackTestTx(t, ctx, tx)
	_, err := NewLeaseRepository().LockAdmission(ctx, tx, AdmissionRequest{
		CredentialID:      issuanceTestID(3, 3),
		DEKVersion:        1,
		CryptoEnvironment: "production",
		WorkerInstanceID:  worker.InstanceID,
		WorkerID:          worker.WorkerID,
		ProcessEpoch:      worker.ProcessEpoch,
	})
	assertRepoError(t, err, ErrWrapperUnavailable)
}

func TestPostgresAcquireLeaseRejectsWorkerAndMK(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	service := newLeaseTestService(pool)

	revokedWorker := seedLeaseWorker(t, ctx, pool, 2)
	seedLeaseAccess(t, ctx, pool, revokedWorker, 1, "revoked")
	revokedOperation := leaseTestOperation(issuanceTestID(4, 59), "lease-access-revoked")
	createLeaseOperation(t, ctx, pool, revokedOperation)
	_, err := service.AcquireLease(ctx, newLeaseCommand(revokedOperation.ID, AttemptIssuance, revokedWorker))
	assertRepoError(t, err, ErrWorkerUnauthorized)
	assertLeaseUntouched(t, ctx, pool, revokedOperation.ID)

	terminatedWorker := seedLeaseWorker(t, ctx, pool, 3)
	seedLeaseAccess(t, ctx, pool, terminatedWorker, 1, "active")
	if _, err := pool.Exec(ctx, `UPDATE worker_instance SET terminated_at = now() WHERE id = $1::uuid`,
		terminatedWorker.InstanceID); err != nil {
		t.Fatal(err)
	}
	terminatedOperation := leaseTestOperation(issuanceTestID(4, 60), "lease-worker-terminated")
	createLeaseOperation(t, ctx, pool, terminatedOperation)
	_, err = service.AcquireLease(ctx, newLeaseCommand(terminatedOperation.ID, AttemptIssuance, terminatedWorker))
	assertRepoError(t, err, ErrInvalidWorker)
	assertLeaseUntouched(t, ctx, pool, terminatedOperation.ID)

	evidenceWorker := seedLeaseWorker(t, ctx, pool, 4)
	seedLeaseAccess(t, ctx, pool, evidenceWorker, 1, "active")
	if _, err := pool.Exec(ctx, `INSERT INTO mk_drain_evidence
		(id, worker_instance_id, worker_id, process_epoch, task_id, node_id,
		 crypto_environment, mk_version, evidence_type, observed_state, exit_code,
		 task_updated_at, observed_at, recorded_by, evidence_ref, details)
		VALUES ($1::uuid, $2::uuid, $3, $4::uuid, 'task', 'node', $5, 1,
			'task_complete', 'complete', 0, now(), now(), 'tester', 'evidence-ref',
			'{"note":"done"}'::jsonb)`,
		issuanceTestID(10, 1), evidenceWorker.InstanceID, evidenceWorker.WorkerID,
		evidenceWorker.ProcessEpoch, leaseTestCryptoEnvironment); err != nil {
		t.Fatal(err)
	}
	evidenceOperation := leaseTestOperation(issuanceTestID(4, 61), "lease-evidence")
	createLeaseOperation(t, ctx, pool, evidenceOperation)
	_, err = service.AcquireLease(ctx, newLeaseCommand(evidenceOperation.ID, AttemptIssuance, evidenceWorker))
	assertRepoError(t, err, ErrInvalidWorker)
	assertLeaseUntouched(t, ctx, pool, evidenceOperation.ID)

	activeWorker := seedLeaseWorker(t, ctx, pool, 5)
	seedLeaseAccess(t, ctx, pool, activeWorker, 1, "active")
	if _, err := pool.Exec(ctx, `UPDATE mk_lifecycle SET state = 'retiring'
		WHERE crypto_environment = $1 AND mk_version = 1`, leaseTestCryptoEnvironment); err != nil {
		t.Fatal(err)
	}
	retiringOperation := leaseTestOperation(issuanceTestID(4, 62), "lease-mk-retiring")
	createLeaseOperation(t, ctx, pool, retiringOperation)
	_, err = service.AcquireLease(ctx, newLeaseCommand(retiringOperation.ID, AttemptIssuance, activeWorker))
	assertRepoError(t, err, ErrMKUnavailable)
	assertLeaseUntouched(t, ctx, pool, retiringOperation.ID)
}

func TestPostgresAcquireLeaseAttemptProvenanceRequired(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 63), "lease-provenance")
	createLeaseOperation(t, ctx, pool, operation)
	result, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatal(err)
	}

	fence := int64(1)
	partial := newTestAttempt(issuanceTestID(5, 63), operation.ID, 2)
	partial.ProcessingLeaseID = &result.LeaseID
	if err := ValidateAttempt(partial); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("validation error = %v; want ErrInvalidLease", err)
	}
	fenceOnly := newTestAttempt(issuanceTestID(5, 64), operation.ID, 3)
	fenceOnly.OperationFenceGeneration = &fence
	if err := ValidateAttempt(fenceOnly); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("validation error = %v; want ErrInvalidLease", err)
	}
	zeroFence := newTestAttempt(issuanceTestID(5, 65), operation.ID, 4)
	zeroFence.ProcessingLeaseID = &result.LeaseID
	zero := int64(0)
	zeroFence.OperationFenceGeneration = &zero
	if err := ValidateAttempt(zeroFence); !errors.Is(err, ErrStaleFencing) {
		t.Fatalf("validation error = %v; want ErrStaleFencing", err)
	}

	tx := beginTestTx(t, ctx, pool)
	assertRepoError(t, NewAttemptRepository().Create(ctx, tx, partial), ErrInvalidLease)
	rollbackTestTx(t, ctx, tx)

	tx = beginTestTx(t, ctx, pool)
	assertRepoError(t, NewAttemptRepository().Create(ctx, tx, fenceOnly), ErrInvalidLease)
	rollbackTestTx(t, ctx, tx)

	foreign := leaseTestOperation(issuanceTestID(4, 71), "lease-provenance-foreign")
	foreign.PosNumber = 2
	createLeaseOperation(t, ctx, pool, foreign)

	tx = beginTestTx(t, ctx, pool)
	foreignProvenance := newTestAttempt(issuanceTestID(5, 66), foreign.ID, 1)
	foreignProvenance.ProcessingLeaseID = &result.LeaseID
	foreignProvenance.OperationFenceGeneration = &fence
	assertRepoError(t, NewAttemptRepository().Create(ctx, tx, foreignProvenance), ErrInvalidLease)
	rollbackTestTx(t, ctx, tx)

	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM issuance_attempt WHERE operation_id = $1::uuid`, operation.ID); count != 1 {
		t.Fatalf("attempts = %d; want 1", count)
	}
}

func TestPostgresAcquireLeaseConcurrentExclusion(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 64), "lease-exclusion")
	createLeaseOperation(t, ctx, pool, operation)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, err := newLeaseTestService(pool).AcquireLease(ctx,
				newLeaseCommand(operation.ID, AttemptIssuance, worker))
			errs[index] = err
		}(i)
	}
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrOperationNotProcessable):
		default:
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful acquisitions = %d; want 1", succeeded)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_usage_lease WHERE operation_id = $1::uuid`, operation.ID); count != 1 {
		t.Fatalf("leases = %d; want 1", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM issuance_attempt WHERE operation_id = $1::uuid`, operation.ID); count != 1 {
		t.Fatalf("attempts = %d; want 1", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid`, operation.ID); count != 1 {
		t.Fatalf("audit events = %d; want 1", count)
	}
	if row := readLeaseOperation(t, ctx, pool, operation.ID); row.Fence != 1 {
		t.Fatalf("fence = %d; want 1", row.Fence)
	}
}

func TestPostgresAcquireLeaseRollsBackOnLeaseConflict(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 65), "lease-conflict")
	createLeaseOperation(t, ctx, pool, operation)

	if _, err := pool.Exec(ctx, `INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, operation_fence_generation,
		 started_at, heartbeat_at, state)
		VALUES ($1::uuid, $2, 1, $3::uuid, $4::uuid, $5, $6::uuid, 5::numeric, 0,
			now(), now(), 'open')`,
		issuanceTestID(9, 40), leaseTestCryptoEnvironment, operation.ID,
		worker.InstanceID, worker.WorkerID, worker.ProcessEpoch); err != nil {
		t.Fatal(err)
	}

	_, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrLeaseConflict)

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "pending" || row.Fence != 0 || row.LeaseID != nil {
		t.Fatalf("operation was not rolled back: %+v", row)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_usage_lease WHERE operation_id = $1::uuid`, operation.ID); count != 1 {
		t.Fatalf("leases = %d; want only the pre-existing one", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM issuance_attempt WHERE operation_id = $1::uuid`, operation.ID); count != 0 {
		t.Fatalf("attempts = %d; want 0", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid`, operation.ID); count != 0 {
		t.Fatalf("audit events = %d; want 0", count)
	}
}

func TestPostgresAcquireLeaseRollsBackOnAuditFailure(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 66), "lease-audit-failure")
	createLeaseOperation(t, ctx, pool, operation)

	fixedID := issuanceTestID(9, 1)
	if _, err := pool.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_id, crypto_environment,
		 mk_version, result)
		VALUES ($1::uuid, 'mk_created', now(), 'automated', $2::uuid, $3, 1, 'success')`,
		fixedID, issuanceTestID(11, 1), leaseTestCryptoEnvironment); err != nil {
		t.Fatal(err)
	}

	service := newLeaseTestService(pool)
	service.newID = func() (string, error) { return fixedID, nil }
	_, err := service.AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrAuditEvent)

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "pending" || row.Fence != 0 || row.LeaseID != nil {
		t.Fatalf("operation was not rolled back: %+v", row)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_usage_lease WHERE operation_id = $1::uuid`, operation.ID); count != 0 {
		t.Fatalf("orphan leases = %d", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM issuance_attempt WHERE operation_id = $1::uuid`, operation.ID); count != 0 {
		t.Fatalf("orphan attempts = %d", count)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE operation_id = $1::uuid`, operation.ID); count != 0 {
		t.Fatalf("orphan audit events = %d", count)
	}
}

func TestPostgresAcquireLeaseConcurrentMKRetirement(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 67), "lease-mk-race")
	createLeaseOperation(t, ctx, pool, operation)

	var wg sync.WaitGroup
	var acquireErr, retireErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, acquireErr = newLeaseTestService(pool).AcquireLease(ctx,
			newLeaseCommand(operation.ID, AttemptIssuance, worker))
	}()
	go func() {
		defer wg.Done()
		_, retireErr = pool.Exec(ctx, `UPDATE mk_lifecycle SET state = 'retiring'
			WHERE crypto_environment = $1 AND mk_version = 1`, leaseTestCryptoEnvironment)
	}()
	wg.Wait()
	if retireErr != nil {
		t.Fatalf("retire mk: %v", retireErr)
	}
	if acquireErr != nil && !errors.Is(acquireErr, ErrMKUnavailable) {
		t.Fatalf("unexpected acquisition error: %v", acquireErr)
	}

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if acquireErr == nil {
		if row.State != "processing" || row.Fence != 1 {
			t.Fatalf("successful acquisition is inconsistent: %+v", row)
		}
	} else if row.State != "pending" || row.Fence != 0 {
		t.Fatalf("failed acquisition left state: %+v", row)
	}
	if count := leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_usage_lease WHERE operation_id = $1::uuid`, operation.ID); count != boolToInt(acquireErr == nil) {
		t.Fatalf("leases = %d", count)
	}

	next := leaseTestOperation(issuanceTestID(4, 68), "lease-mk-after-retire")
	createLeaseOperation(t, ctx, pool, next)
	_, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(next.ID, AttemptIssuance, worker))
	assertRepoError(t, err, ErrMKUnavailable)
	assertLeaseUntouched(t, ctx, pool, next.ID)
}

func TestPostgresAcquireLeaseConcurrentCredentialDisable(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 69), "lease-credential-race")
	createLeaseOperation(t, ctx, pool, operation)

	var wg sync.WaitGroup
	var acquireErr, disableErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, acquireErr = newLeaseTestService(pool).AcquireLease(ctx,
			newLeaseCommand(operation.ID, AttemptIssuance, worker))
	}()
	go func() {
		defer wg.Done()
		_, disableErr = pool.Exec(ctx, `UPDATE fiscal_credential SET state = 'disabled'
			WHERE id = $1::uuid`, issuanceTestID(3, 3))
	}()
	wg.Wait()
	if disableErr != nil {
		t.Fatalf("disable credential: %v", disableErr)
	}
	if acquireErr != nil && !errors.Is(acquireErr, ErrInvalidFiscalCredential) {
		t.Fatalf("unexpected acquisition error: %v", acquireErr)
	}

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if acquireErr == nil {
		if row.State != "processing" || row.Fence != 1 {
			t.Fatalf("successful acquisition is inconsistent: %+v", row)
		}
	} else if row.State != "pending" || row.Fence != 0 {
		t.Fatalf("failed acquisition left state: %+v", row)
	}
}

func TestPostgresAcquireLeaseConcurrentWorkerTermination(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	operation := leaseTestOperation(issuanceTestID(4, 70), "lease-worker-race")
	createLeaseOperation(t, ctx, pool, operation)

	var wg sync.WaitGroup
	var acquireErr, terminateErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, acquireErr = newLeaseTestService(pool).AcquireLease(ctx,
			newLeaseCommand(operation.ID, AttemptIssuance, worker))
	}()
	go func() {
		defer wg.Done()
		_, terminateErr = pool.Exec(ctx, `UPDATE worker_instance SET terminated_at = now()
			WHERE id = $1::uuid`, worker.InstanceID)
	}()
	wg.Wait()
	if acquireErr != nil && !errors.Is(acquireErr, ErrInvalidWorker) {
		t.Fatalf("unexpected acquisition error: %v", acquireErr)
	}

	var terminated bool
	if err := pool.QueryRow(ctx, `SELECT terminated_at IS NOT NULL FROM worker_instance
		WHERE id = $1::uuid`, worker.InstanceID).Scan(&terminated); err != nil {
		t.Fatal(err)
	}
	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if terminated && row.State == "processing" {
		t.Fatalf("terminated worker holds an operation: %+v", row)
	}
	if acquireErr == nil && terminated {
		t.Fatalf("worker terminated after a successful admission")
	}
	if terminateErr != nil && row.State == "processing" {
		// The termination trigger refuses while an open lease exists.
		return
	}
	if !terminated && acquireErr != nil {
		t.Fatalf("acquisition failed but the worker is alive: %v", acquireErr)
	}
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
