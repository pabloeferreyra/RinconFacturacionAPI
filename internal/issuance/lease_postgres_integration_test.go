package issuance

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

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
	operation.IssuerCUIT = "20123456789"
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
		 nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ($1::uuid, 1, $2, $3, $4, $5, 1, $6,
			decode(repeat('05', 32), 'hex'), 'active')`,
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
	// The first number stays reserved while the operation is open. Resolving it
	// lets the next issuance of the same fiscal scope acquire a number.
	if _, err := pool.Exec(ctx, `UPDATE issuance_attempt
		SET status = 'arca_authorized', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE operation_id = $1::uuid`, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE invoice_operation
		SET state = 'authorized', processing_lease_id = NULL,
			processing_fence_generation = NULL, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, first.ID); err != nil {
		t.Fatal(err)
	}

	second := leaseTestOperation(issuanceTestID(4, 53), "lease-fence-2")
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

func seedHeartbeatScope(t *testing.T, ctx context.Context, pool *pgxpool.Pool) leaseTestWorker {
	t.Helper()
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)
	return worker
}

func newHeartbeatCommand(acquired AcquiredLease, worker leaseTestWorker) HeartbeatLeaseCommand {
	return HeartbeatLeaseCommand{
		OperationID:              acquired.Operation.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
	}
}

func acquireHeartbeatLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, operation Operation, worker leaseTestWorker) AcquiredLease {
	t.Helper()
	acquired, err := newLeaseTestService(pool).AcquireLease(ctx, newLeaseCommand(operation.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	return acquired
}

type leaseHeartbeatRow struct {
	HeartbeatAt    time.Time
	UpdatedAt      time.Time
	State          string
	Fence          string
	OperationFence int64
}

func readLeaseHeartbeat(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string) leaseHeartbeatRow {
	t.Helper()
	var row leaseHeartbeatRow
	if err := pool.QueryRow(ctx, `SELECT heartbeat_at, updated_at, state,
		fence_generation::text, operation_fence_generation
		FROM mk_usage_lease WHERE id = $1::uuid`, leaseID).Scan(
		&row.HeartbeatAt, &row.UpdatedAt, &row.State, &row.Fence, &row.OperationFence); err != nil {
		t.Fatalf("read lease heartbeat: %v", err)
	}
	return row
}

func insertHeartbeatLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, operationID string, worker leaseTestWorker, operationFence int64, ageSeconds int) {
	t.Helper()
	_, err := pool.Exec(ctx, `INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, operation_fence_generation,
		 started_at, heartbeat_at, state)
		VALUES ($1::uuid, $2, 1, $3::uuid, $4::uuid, $5, $6::uuid, 5::numeric, $7,
			clock_timestamp() - make_interval(secs => $8),
			clock_timestamp() - make_interval(secs => $9), 'open')`,
		leaseID, leaseTestCryptoEnvironment, operationID, worker.InstanceID,
		worker.WorkerID, worker.ProcessEpoch, operationFence, ageSeconds+30, ageSeconds)
	if err != nil {
		t.Fatalf("insert heartbeat lease: %v", err)
	}
}

func assertLeaseHeartbeatUnchanged(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, before leaseHeartbeatRow) {
	t.Helper()
	after := readLeaseHeartbeat(t, ctx, pool, leaseID)
	if !after.HeartbeatAt.Equal(before.HeartbeatAt) || !after.UpdatedAt.Equal(before.UpdatedAt) ||
		after.State != before.State || after.Fence != before.Fence ||
		after.OperationFence != before.OperationFence {
		t.Fatalf("lease changed after a failed heartbeat: before=%+v after=%+v", before, after)
	}
}

func TestPostgresHeartbeatLease(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 80), "heartbeat-success")
	createLeaseOperation(t, ctx, pool, operation)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)
	before := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)

	result, err := NewHeartbeatLeaseService(pool).Heartbeat(ctx, newHeartbeatCommand(acquired, worker))
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if result.OperationID != operation.ID || result.LeaseID != acquired.LeaseID || result.HeartbeatAt.IsZero() {
		t.Fatalf("unexpected heartbeat result: %+v", result)
	}

	after := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)
	if !after.HeartbeatAt.Equal(result.HeartbeatAt) {
		t.Fatalf("returned heartbeat = %v; stored = %v", result.HeartbeatAt, after.HeartbeatAt)
	}
	if !after.HeartbeatAt.After(before.HeartbeatAt) {
		t.Fatalf("heartbeat_at did not advance: before=%v after=%v", before.HeartbeatAt, after.HeartbeatAt)
	}
	if !after.UpdatedAt.After(before.UpdatedAt) {
		t.Fatalf("updated_at did not advance: before=%v after=%v", before.UpdatedAt, after.UpdatedAt)
	}
	if after.State != "open" || after.Fence != "5" ||
		after.OperationFence != acquired.OperationFenceGeneration {
		t.Fatalf("heartbeat changed lease state or fences: %+v", after)
	}

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "processing" || row.Fence != acquired.OperationFenceGeneration ||
		row.LeaseID == nil || *row.LeaseID != acquired.LeaseID ||
		row.LeaseFence == nil || *row.LeaseFence != acquired.OperationFenceGeneration {
		t.Fatalf("heartbeat changed the operation: %+v", row)
	}
}

func TestPostgresHeartbeatLeaseRejectsInvalidOwnership(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 81), "heartbeat-reject")
	other := leaseTestOperation(issuanceTestID(4, 82), "heartbeat-reject-other")
	createLeaseOperation(t, ctx, pool, operation)
	createLeaseOperation(t, ctx, pool, other)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)
	before := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)
	service := NewHeartbeatLeaseService(pool)
	command := newHeartbeatCommand(acquired, worker)

	unknownLease := command
	unknownLease.LeaseID = issuanceTestID(9, 70)
	_, err := service.Heartbeat(ctx, unknownLease)
	assertRepoError(t, err, ErrInvalidLease)

	pendingOperation := command
	pendingOperation.OperationID = other.ID
	_, err = service.Heartbeat(ctx, pendingOperation)
	assertRepoError(t, err, ErrInvalidLease)

	foreignLease := command
	foreignLease.OperationID = other.ID
	foreignLease.OperationFenceGeneration = 1
	_, err = service.Heartbeat(ctx, foreignLease)
	assertRepoError(t, err, ErrInvalidLease)

	otherWorker := command
	otherWorker.WorkerID = "other-worker"
	_, err = service.Heartbeat(ctx, otherWorker)
	assertRepoError(t, err, ErrInvalidLease)

	otherInstance := command
	otherInstance.WorkerInstanceID = issuanceTestID(7, 9)
	_, err = service.Heartbeat(ctx, otherInstance)
	assertRepoError(t, err, ErrInvalidLease)

	otherEpoch := command
	otherEpoch.ProcessEpoch = issuanceTestID(8, 9)
	_, err = service.Heartbeat(ctx, otherEpoch)
	assertRepoError(t, err, ErrInvalidLease)

	staleFence := command
	staleFence.OperationFenceGeneration = acquired.OperationFenceGeneration + 1
	_, err = service.Heartbeat(ctx, staleFence)
	assertRepoError(t, err, ErrStaleFencing)

	zeroFence := command
	zeroFence.OperationFenceGeneration = 0
	_, err = service.Heartbeat(ctx, zeroFence)
	assertRepoError(t, err, ErrStaleFencing)

	invalidIdentity := command
	invalidIdentity.OperationID = "bad"
	_, err = service.Heartbeat(ctx, invalidIdentity)
	assertRepoError(t, err, ErrValidation)

	missingWorker := command
	missingWorker.WorkerID = "  "
	_, err = service.Heartbeat(ctx, missingWorker)
	assertRepoError(t, err, ErrInvalidWorker)

	assertLeaseHeartbeatUnchanged(t, ctx, pool, acquired.LeaseID, before)
	if row := readLeaseOperation(t, ctx, pool, operation.ID); row.State != "processing" ||
		row.Fence != acquired.OperationFenceGeneration || row.LeaseID == nil ||
		*row.LeaseID != acquired.LeaseID {
		t.Fatalf("rejected heartbeats changed the operation: %+v", row)
	}

	if _, err := pool.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, acquired.LeaseID); err != nil {
		t.Fatal(err)
	}
	closed := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)
	_, err = service.Heartbeat(ctx, command)
	assertRepoError(t, err, ErrInvalidLease)
	assertLeaseHeartbeatUnchanged(t, ctx, pool, acquired.LeaseID, closed)
}

func TestPostgresHeartbeatLeaseRejectsExpired(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 83), "heartbeat-expired")
	fence := int64(1)
	leaseID := issuanceTestID(9, 50)
	operation.State = OperationProcessing
	operation.FenceGeneration = fence
	operation.ProcessingLeaseID = &leaseID
	operation.ProcessingFenceGeneration = &fence
	insertHeartbeatLease(t, ctx, pool, leaseID, operation.ID, worker, fence, 31)
	createLeaseOperation(t, ctx, pool, operation)
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	result, err := NewHeartbeatLeaseService(pool).Heartbeat(ctx, HeartbeatLeaseCommand{
		OperationID:              operation.ID,
		LeaseID:                  leaseID,
		OperationFenceGeneration: fence,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
	})
	assertRepoError(t, err, ErrLeaseExpired)
	if !result.HeartbeatAt.IsZero() {
		t.Fatalf("expired heartbeat returned a timestamp: %+v", result)
	}
	assertLeaseHeartbeatUnchanged(t, ctx, pool, leaseID, before)
	if row := readLeaseOperation(t, ctx, pool, operation.ID); row.State != "processing" || row.Fence != fence {
		t.Fatalf("expired heartbeat changed the operation: %+v", row)
	}
}

func TestPostgresHeartbeatLeaseRejectsRecovered(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 84), "heartbeat-recovered")
	createLeaseOperation(t, ctx, pool, operation)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)

	tx := beginTestTx(t, ctx, pool)
	if _, err := tx.Exec(ctx, `SELECT id FROM invoice_operation WHERE id = $1::uuid FOR UPDATE`, operation.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, acquired.LeaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE invoice_operation
		SET state = 'uncertain', processing_lease_id = NULL,
			processing_fence_generation = NULL, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, operation.ID); err != nil {
		t.Fatal(err)
	}
	commitTestTx(t, ctx, tx)

	before := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)
	_, err := NewHeartbeatLeaseService(pool).Heartbeat(ctx, newHeartbeatCommand(acquired, worker))
	assertRepoError(t, err, ErrInvalidLease)
	assertLeaseHeartbeatUnchanged(t, ctx, pool, acquired.LeaseID, before)

	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "uncertain" || row.LeaseID != nil || row.LeaseFence != nil {
		t.Fatalf("recovered operation changed again: %+v", row)
	}
}

func TestPostgresHeartbeatLeaseConcurrent(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 85), "heartbeat-concurrent")
	createLeaseOperation(t, ctx, pool, operation)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)
	service := NewHeartbeatLeaseService(pool)

	const count = 3
	results := make([]LeaseHeartbeat, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = service.Heartbeat(ctx, newHeartbeatCommand(acquired, worker))
		}(i)
	}
	wg.Wait()

	var latest time.Time
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("concurrent heartbeat %d: %v", i, errs[i])
		}
		if results[i].HeartbeatAt.After(latest) {
			latest = results[i].HeartbeatAt
		}
	}
	after := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID)
	if !after.HeartbeatAt.Equal(latest) {
		t.Fatalf("stored heartbeat = %v; latest returned = %v", after.HeartbeatAt, latest)
	}
	if after.State != "open" || after.Fence != "5" ||
		after.OperationFence != acquired.OperationFenceGeneration {
		t.Fatalf("concurrent heartbeats changed lease state or fences: %+v", after)
	}
	if row := readLeaseOperation(t, ctx, pool, operation.ID); row.State != "processing" ||
		row.Fence != acquired.OperationFenceGeneration {
		t.Fatalf("concurrent heartbeats changed the operation: %+v", row)
	}
}

func TestPostgresHeartbeatLeaseSerializesWithRecovery(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 86), "heartbeat-recovery-race")
	createLeaseOperation(t, ctx, pool, operation)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)

	var wg sync.WaitGroup
	var heartbeatErr, recoveryErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, heartbeatErr = NewHeartbeatLeaseService(pool).Heartbeat(ctx, newHeartbeatCommand(acquired, worker))
	}()
	go func() {
		defer wg.Done()
		tx, err := pool.Begin(ctx)
		if err != nil {
			recoveryErr = err
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT id FROM invoice_operation WHERE id = $1::uuid FOR UPDATE`, operation.ID); err != nil {
			recoveryErr = err
			return
		}
		if _, err := tx.Exec(ctx, `UPDATE mk_usage_lease
			SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
			WHERE id = $1::uuid`, acquired.LeaseID); err != nil {
			recoveryErr = err
			return
		}
		if _, err := tx.Exec(ctx, `UPDATE invoice_operation
			SET state = 'uncertain', processing_lease_id = NULL,
				processing_fence_generation = NULL, updated_at = clock_timestamp()
			WHERE id = $1::uuid`, operation.ID); err != nil {
			recoveryErr = err
			return
		}
		recoveryErr = tx.Commit(ctx)
	}()
	wg.Wait()

	if recoveryErr != nil {
		t.Fatalf("simulated recovery: %v", recoveryErr)
	}
	if heartbeatErr != nil && !errors.Is(heartbeatErr, ErrInvalidLease) {
		t.Fatalf("unexpected heartbeat error during recovery: %v", heartbeatErr)
	}
	row := readLeaseOperation(t, ctx, pool, operation.ID)
	if row.State != "uncertain" || row.LeaseID != nil || row.LeaseFence != nil {
		t.Fatalf("operation is inconsistent after the race: %+v", row)
	}
	if lease := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID); lease.State != "aborted" {
		t.Fatalf("lease is inconsistent after the race: %+v", lease)
	}
}

func TestPostgresListExpiredLeases(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	repo := NewLeaseRepository()
	expiredNewer := issuanceTestID(9, 80)
	expiredOlder := issuanceTestID(9, 81)
	valid := issuanceTestID(9, 82)
	abortedID := issuanceTestID(9, 83)
	stalledID := issuanceTestID(9, 84)
	insertHeartbeatLease(t, ctx, pool, expiredNewer, issuanceTestID(4, 90), worker, 1, 31)
	insertHeartbeatLease(t, ctx, pool, expiredOlder, issuanceTestID(4, 91), worker, 1, 45)
	insertHeartbeatLease(t, ctx, pool, valid, issuanceTestID(4, 92), worker, 1, 20)
	insertHeartbeatLease(t, ctx, pool, abortedID, issuanceTestID(4, 93), worker, 1, 31)
	insertHeartbeatLease(t, ctx, pool, stalledID, issuanceTestID(4, 94), worker, 1, 31)
	if _, err := pool.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, abortedID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'stalled', stalled_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, stalledID); err != nil {
		t.Fatal(err)
	}

	before := make(map[string]leaseHeartbeatRow)
	for _, id := range []string{expiredNewer, expiredOlder, valid, abortedID, stalledID} {
		before[id] = readLeaseHeartbeat(t, ctx, pool, id)
	}

	leases, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatalf("list expired leases: %v", err)
	}
	if len(leases) != 2 {
		t.Fatalf("expired leases = %d; want 2: %+v", len(leases), leases)
	}
	if leases[0].ID != expiredOlder || leases[1].ID != expiredNewer {
		t.Fatalf("unexpected order: %s, %s", leases[0].ID, leases[1].ID)
	}
	got := leases[1]
	if got.OperationID != issuanceTestID(4, 90) ||
		got.WorkerInstanceID != worker.InstanceID || got.WorkerID != worker.WorkerID ||
		got.ProcessEpoch != worker.ProcessEpoch ||
		got.CryptoEnvironment != leaseTestCryptoEnvironment || got.MKVersion != 1 ||
		got.OperationFenceGeneration != 1 || got.HeartbeatAt.IsZero() {
		t.Fatalf("unexpected expired lease fields: %+v", got)
	}

	tx := beginTestTx(t, ctx, pool)
	inTx, err := repo.ListExpired(ctx, tx, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatalf("list expired leases in tx: %v", err)
	}
	if len(inTx) != 2 {
		t.Fatalf("expired leases in tx = %d; want 2", len(inTx))
	}
	rollbackTestTx(t, ctx, tx)

	for id, snapshot := range before {
		assertLeaseHeartbeatUnchanged(t, ctx, pool, id, snapshot)
	}
}

func TestPostgresListExpiredLeasesPagination(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	repo := NewLeaseRepository()

	ids := make([]string, 5)
	for i := 0; i < len(ids); i++ {
		ids[i] = issuanceTestID(9, 90+i)
		insertHeartbeatLease(t, ctx, pool, ids[i], issuanceTestID(4, 100+i), worker, 1, 31+i)
	}

	var all []ExpiredLease
	var cursor *ExpiredLeaseCursor
	for page := 0; ; page++ {
		if page > 10 {
			t.Fatal("pagination did not finish")
		}
		result, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("list page %d: %v", page, err)
		}
		all = append(all, result...)
		if len(result) < 2 {
			break
		}
		last := result[len(result)-1]
		cursor = &ExpiredLeaseCursor{HeartbeatAt: last.HeartbeatAt, LeaseID: last.ID}
	}
	if len(all) != len(ids) {
		t.Fatalf("paged leases = %d; want %d", len(all), len(ids))
	}
	seen := make(map[string]bool)
	for i, lease := range all {
		if seen[lease.ID] {
			t.Fatalf("duplicate lease %s on page traversal", lease.ID)
		}
		seen[lease.ID] = true
		want := ids[len(ids)-1-i]
		if lease.ID != want {
			t.Fatalf("lease %d = %s; want %s", i, lease.ID, want)
		}
	}

	full, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != len(all) {
		t.Fatalf("full list = %d; paged = %d", len(full), len(all))
	}
	for i := range full {
		if full[i].ID != all[i].ID || !full[i].HeartbeatAt.Equal(all[i].HeartbeatAt) {
			t.Fatalf("unstable order at %d: full=%s paged=%s", i, full[i].ID, all[i].ID)
		}
	}

	limited, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 3 {
		t.Fatalf("limited leases = %d; want 3", len(limited))
	}
}

func TestPostgresListExpiredLeasesStableOrder(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	repo := NewLeaseRepository()

	first := issuanceTestID(9, 95)
	second := issuanceTestID(9, 96)
	for _, fixture := range []struct {
		leaseID string
		opID    string
	}{{second, issuanceTestID(4, 110)}, {first, issuanceTestID(4, 111)}} {
		if _, err := pool.Exec(ctx, `INSERT INTO mk_usage_lease
			(id, crypto_environment, mk_version, operation_id, worker_instance_id,
			 worker_id, process_epoch, fence_generation, operation_fence_generation,
			 started_at, heartbeat_at, state)
			VALUES ($1::uuid, $2, 1, $3::uuid, $4::uuid, $5, $6::uuid, 5::numeric, 1,
				TIMESTAMPTZ '2020-01-01 00:00:00+00' - interval '1 minute',
				TIMESTAMPTZ '2020-01-01 00:00:00+00', 'open')`,
			fixture.leaseID, leaseTestCryptoEnvironment, fixture.opID,
			worker.InstanceID, worker.WorkerID, worker.ProcessEpoch); err != nil {
			t.Fatalf("insert tie fixture: %v", err)
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		leases, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(leases) != 2 {
			t.Fatalf("leases = %d; want 2", len(leases))
		}
		if leases[0].ID != first || leases[1].ID != second {
			t.Fatalf("tie order = %s, %s; want %s, %s", leases[0].ID, leases[1].ID, first, second)
		}
	}
}

func TestPostgresListExpiredLeasesConcurrent(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	repo := NewLeaseRepository()
	leaseIDs := []string{issuanceTestID(9, 97), issuanceTestID(9, 98)}
	for i, id := range leaseIDs {
		insertHeartbeatLease(t, ctx, pool, id, issuanceTestID(4, 120+i), worker, 1, 31)
	}

	const watchers = 3
	results := make([][]ExpiredLease, watchers)
	errs := make([]error, watchers)
	var wg sync.WaitGroup
	for i := 0; i < watchers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
		}(i)
	}
	wg.Wait()

	for i := range results {
		if errs[i] != nil {
			t.Fatalf("watcher %d: %v", i, errs[i])
		}
		if len(results[i]) != len(leaseIDs) {
			t.Fatalf("watcher %d returned %d leases; want %d", i, len(results[i]), len(leaseIDs))
		}
		for j, lease := range results[i] {
			if lease.ID != results[0][j].ID {
				t.Fatalf("watcher %d diverged at %d", i, j)
			}
		}
	}
}

func TestPostgresListExpiredLeasesWithConcurrentHeartbeat(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operation := leaseTestOperation(issuanceTestID(4, 130), "watchdog-heartbeat")
	createLeaseOperation(t, ctx, pool, operation)
	acquired := acquireHeartbeatLease(t, ctx, pool, operation, worker)
	repo := NewLeaseRepository()

	var wg sync.WaitGroup
	var heartbeatErr, detectionErr error
	var detected []ExpiredLease
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, heartbeatErr = NewHeartbeatLeaseService(pool).Heartbeat(ctx, newHeartbeatCommand(acquired, worker))
	}()
	go func() {
		defer wg.Done()
		detected, detectionErr = repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	}()
	wg.Wait()

	if heartbeatErr != nil {
		t.Fatalf("heartbeat: %v", heartbeatErr)
	}
	if detectionErr != nil {
		t.Fatalf("detection: %v", detectionErr)
	}
	if len(detected) != 0 {
		t.Fatalf("fresh lease was reported as expired: %+v", detected)
	}
	after, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("renewed lease is still a candidate: %+v", after)
	}
	if row := readLeaseHeartbeat(t, ctx, pool, acquired.LeaseID); row.State != "open" {
		t.Fatalf("heartbeat race changed the lease: %+v", row)
	}
}

func TestPostgresListExpiredLeasesResultBecomesStale(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	repo := NewLeaseRepository()
	leaseID := issuanceTestID(9, 99)
	insertHeartbeatLease(t, ctx, pool, leaseID, issuanceTestID(4, 140), worker, 1, 31)

	detected, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(detected) != 1 || detected[0].ID != leaseID {
		t.Fatalf("unexpected detection: %+v", detected)
	}

	// Simulate a committed renewal, like the one a heartbeat produces.
	if _, err := pool.Exec(ctx, `UPDATE mk_usage_lease
		SET heartbeat_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, leaseID); err != nil {
		t.Fatal(err)
	}
	stale, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 0 {
		t.Fatalf("renewed lease is still a candidate: %+v", stale)
	}
}

func TestPostgresListExpiredLeasesValidation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	repo := NewLeaseRepository()

	requests := []ExpiredLeaseRequest{
		{Limit: 0},
		{Limit: -1},
		{Limit: 101},
		{Limit: 10, Cursor: &ExpiredLeaseCursor{HeartbeatAt: time.Now(), LeaseID: "bad"}},
		{Limit: 10, Cursor: &ExpiredLeaseCursor{LeaseID: issuanceTestID(9, 99)}},
	}
	for _, request := range requests {
		_, err := repo.ListExpired(ctx, pool, request)
		assertRepoError(t, err, ErrValidation)
	}

	leases, err := repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if leases == nil || len(leases) != 0 {
		t.Fatalf("empty result = %#v; want an initialized empty slice", leases)
	}
	leases, err = repo.ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if leases == nil || len(leases) != 0 {
		t.Fatalf("empty result = %#v; want an initialized empty slice", leases)
	}
}

func seedRecoverableLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, worker leaseTestWorker,
	operationID, leaseID, attemptID, key string, ageSeconds int) {
	t.Helper()
	fence := int64(1)
	operation := leaseTestOperation(operationID, key)
	operation.State = OperationProcessing
	operation.FenceGeneration = fence
	operation.ProcessingLeaseID = &leaseID
	operation.ProcessingFenceGeneration = &fence
	insertHeartbeatLease(t, ctx, pool, leaseID, operationID, worker, fence, ageSeconds)
	createLeaseOperation(t, ctx, pool, operation)
	attempt := newTestAttempt(attemptID, operationID, 1)
	attempt.ProcessingLeaseID = &leaseID
	attempt.OperationFenceGeneration = &fence
	createTestAttempt(t, ctx, pool, NewAttemptRepository(), attempt)
}

func newRecoveryCommand(operationID, leaseID string, worker leaseTestWorker) RecoverLeaseCommand {
	return RecoverLeaseCommand{
		OperationID:              operationID,
		LeaseID:                  leaseID,
		OperationFenceGeneration: 1,
		WorkerInstanceID:         worker.InstanceID,
		WorkerID:                 worker.WorkerID,
		ProcessEpoch:             worker.ProcessEpoch,
	}
}

func readLeaseResolvedEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string) int {
	t.Helper()
	return leaseCount(t, ctx, pool,
		`SELECT count(*) FROM mk_audit_event WHERE lease_id = $1::uuid AND event_type = 'lease_resolved'`,
		leaseID)
}

func TestPostgresRecoverLease(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 150)
	leaseID := issuanceTestID(9, 150)
	attemptID := issuanceTestID(5, 150)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, attemptID, "recovery-success", 31)
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	result, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	if err != nil {
		t.Fatalf("recover lease: %v", err)
	}
	if result.Operation.ID != operationID || result.Operation.State != OperationUncertain ||
		result.Operation.FenceGeneration != 1 || result.Operation.ProcessingLeaseID != nil ||
		result.Operation.ProcessingFenceGeneration != nil {
		t.Fatalf("unexpected recovered operation: %+v", result.Operation)
	}
	if result.Attempt.Status != AttemptUncertain || result.Attempt.FinishedAt == nil ||
		result.Attempt.ProcessingLeaseID == nil || *result.Attempt.ProcessingLeaseID != leaseID ||
		result.Attempt.OperationFenceGeneration == nil || *result.Attempt.OperationFenceGeneration != 1 {
		t.Fatalf("unexpected recovered attempt: %+v", result.Attempt)
	}
	if result.Lease.ID != leaseID || result.Lease.OperationID != operationID ||
		result.Lease.State != "aborted" || result.Lease.FinishedAt.IsZero() ||
		!result.Lease.HeartbeatAt.Equal(before.HeartbeatAt) ||
		result.Lease.CryptoEnvironment != leaseTestCryptoEnvironment || result.Lease.MKVersion != 1 {
		t.Fatalf("unexpected recovered lease: %+v", result.Lease)
	}

	row := readLeaseOperation(t, ctx, pool, operationID)
	if row.State != "uncertain" || row.Fence != 1 || row.LeaseID != nil || row.LeaseFence != nil {
		t.Fatalf("unexpected stored operation: %+v", row)
	}
	after := readLeaseHeartbeat(t, ctx, pool, leaseID)
	if after.State != "aborted" || !after.HeartbeatAt.Equal(before.HeartbeatAt) ||
		!after.UpdatedAt.After(before.UpdatedAt) || after.Fence != "5" || after.OperationFence != 1 {
		t.Fatalf("unexpected stored lease: %+v", after)
	}
	storedAttempt, err := readStoredAttempt(t, ctx, pool, operationID)
	if err != nil {
		t.Fatal(err)
	}
	if storedAttempt.Status != AttemptUncertain || storedAttempt.FinishedAt == nil ||
		storedAttempt.ProcessingLeaseID == nil || *storedAttempt.ProcessingLeaseID != leaseID ||
		storedAttempt.OperationFenceGeneration == nil || *storedAttempt.OperationFenceGeneration != 1 {
		t.Fatalf("unexpected stored attempt: %+v", storedAttempt)
	}

	var eventType, actorType, actorID, environment, resultValue string
	var workerInstanceID, leaseRef, operationRef string
	var mkVersion int64
	var actorWorker, credentialID, dekVersion *string
	if err := pool.QueryRow(ctx, `SELECT event_type, actor_type, actor_id::text,
		actor_worker_instance_id::text, crypto_environment, mk_version,
		worker_instance_id::text, lease_id::text, operation_id::text, result,
		credential_id::text, dek_version::text
		FROM mk_audit_event WHERE lease_id = $1::uuid AND event_type = 'lease_resolved'`,
		leaseID).Scan(&eventType, &actorType, &actorID, &actorWorker, &environment, &mkVersion,
		&workerInstanceID, &leaseRef, &operationRef, &resultValue, &credentialID, &dekVersion); err != nil {
		t.Fatalf("read resolved audit event: %v", err)
	}
	if eventType != "lease_resolved" || actorType != "automated" ||
		actorID != "00000000-0000-4000-8000-000000000001" || actorWorker != nil ||
		environment != leaseTestCryptoEnvironment || mkVersion != 1 ||
		workerInstanceID != worker.InstanceID || leaseRef != leaseID || operationRef != operationID ||
		resultValue != "success" || credentialID != nil || dekVersion != nil {
		t.Fatalf("unexpected audit event: type=%s actor=%s/%s env=%s mk=%d worker=%s lease=%s op=%s result=%s cred=%v dek=%v",
			eventType, actorType, actorID, environment, mkVersion, workerInstanceID, leaseRef,
			operationRef, resultValue, credentialID, dekVersion)
	}
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 1 {
		t.Fatalf("lease_resolved events = %d; want 1", count)
	}

	_, err = NewHeartbeatLeaseService(pool).Heartbeat(ctx, HeartbeatLeaseCommand{
		OperationID: operationID, LeaseID: leaseID, OperationFenceGeneration: 1,
		WorkerInstanceID: worker.InstanceID, WorkerID: worker.WorkerID,
		ProcessEpoch: worker.ProcessEpoch,
	})
	assertRepoError(t, err, ErrInvalidLease)
}

func TestPostgresRecoverLeaseRejectsRenewed(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 151)
	leaseID := issuanceTestID(9, 151)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 151), "recovery-renewed", 20)
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	_, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	assertRepoError(t, err, ErrLeaseNotRecoverable)

	row := readLeaseOperation(t, ctx, pool, operationID)
	if row.State != "processing" || row.LeaseID == nil || *row.LeaseID != leaseID {
		t.Fatalf("rejected recovery changed the operation: %+v", row)
	}
	assertLeaseHeartbeatUnchanged(t, ctx, pool, leaseID, before)
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 0 {
		t.Fatalf("lease_resolved events = %d; want 0", count)
	}
}

func TestPostgresRecoverLeaseRejectsResolvedLease(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 152)
	leaseID := issuanceTestID(9, 152)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 152), "recovery-resolved", 31)
	if _, err := pool.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, leaseID); err != nil {
		t.Fatal(err)
	}

	_, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	assertRepoError(t, err, ErrLeaseNotRecoverable)
	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "processing" {
		t.Fatalf("rejected recovery changed the operation: %+v", row)
	}
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 0 {
		t.Fatalf("lease_resolved events = %d; want 0", count)
	}
}

func TestPostgresRecoverLeaseRejectsNonProcessingOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 153)
	leaseID := issuanceTestID(9, 153)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 153), "recovery-not-processing", 31)
	if _, err := pool.Exec(ctx, `UPDATE invoice_operation
		SET state = 'uncertain', processing_lease_id = NULL,
			processing_fence_generation = NULL, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, operationID); err != nil {
		t.Fatal(err)
	}

	_, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	assertRepoError(t, err, ErrLeaseNotRecoverable)
	if lease := readLeaseHeartbeat(t, ctx, pool, leaseID); lease.State != "open" {
		t.Fatalf("rejected recovery changed the lease: %+v", lease)
	}
}

func TestPostgresRecoverLeaseRejectsFinishedAttempt(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 154)
	leaseID := issuanceTestID(9, 154)
	attemptID := issuanceTestID(5, 154)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, attemptID, "recovery-attempt", 31)
	if _, err := pool.Exec(ctx, `UPDATE issuance_attempt
		SET status = 'uncertain', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid`, attemptID); err != nil {
		t.Fatal(err)
	}
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	_, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	assertRepoError(t, err, ErrLeaseNotRecoverable)
	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "processing" {
		t.Fatalf("rejected recovery changed the operation: %+v", row)
	}
	assertLeaseHeartbeatUnchanged(t, ctx, pool, leaseID, before)
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 0 {
		t.Fatalf("lease_resolved events = %d; want 0", count)
	}
}

func TestPostgresRecoverLeaseRejectsInconsistentFence(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 155)
	leaseID := issuanceTestID(9, 155)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 155), "recovery-fence", 31)
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	command := newRecoveryCommand(operationID, leaseID, worker)
	command.OperationFenceGeneration = 2
	_, err := NewRecoverLeaseService(pool).RecoverLease(ctx, command)
	assertRepoError(t, err, ErrLeaseNotRecoverable)

	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "processing" || row.Fence != 1 {
		t.Fatalf("rejected recovery changed the operation: %+v", row)
	}
	assertLeaseHeartbeatUnchanged(t, ctx, pool, leaseID, before)
}

func TestPostgresRecoverLeaseRollsBackOnAuditFailure(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 156)
	leaseID := issuanceTestID(9, 156)
	attemptID := issuanceTestID(5, 156)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, attemptID, "recovery-audit-failure", 31)
	before := readLeaseHeartbeat(t, ctx, pool, leaseID)

	fixedID := issuanceTestID(9, 157)
	if _, err := pool.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_id, crypto_environment, mk_version, result)
		VALUES ($1::uuid, 'mk_created', now(), 'automated', $2::uuid, $3, 1, 'success')`,
		fixedID, "00000000-0000-4000-8000-000000000002", leaseTestCryptoEnvironment); err != nil {
		t.Fatal(err)
	}

	service := NewRecoverLeaseService(pool)
	service.newID = func() (string, error) { return fixedID, nil }
	_, err := service.RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	assertRepoError(t, err, ErrAuditEvent)

	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "processing" ||
		row.LeaseID == nil || *row.LeaseID != leaseID {
		t.Fatalf("rollback did not restore the operation: %+v", row)
	}
	assertLeaseHeartbeatUnchanged(t, ctx, pool, leaseID, before)
	attempt, err := readStoredAttempt(t, ctx, pool, operationID)
	if err != nil {
		t.Fatal(err)
	}
	if attempt.Status != AttemptStarted {
		t.Fatalf("rollback did not restore the attempt: %+v", attempt)
	}
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 0 {
		t.Fatalf("lease_resolved events = %d; want 0", count)
	}
}

func TestPostgresRecoverLeaseConcurrent(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 158)
	leaseID := issuanceTestID(9, 158)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 158), "recovery-concurrent", 31)

	service := NewRecoverLeaseService(pool)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, errs[index] = service.RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
		}(i)
	}
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrLeaseNotRecoverable):
		default:
			t.Fatalf("unexpected concurrent recovery error: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful recoveries = %d; want 1", succeeded)
	}
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 1 {
		t.Fatalf("lease_resolved events = %d; want 1", count)
	}
	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "uncertain" || row.LeaseID != nil {
		t.Fatalf("operation is inconsistent: %+v", row)
	}
	if lease := readLeaseHeartbeat(t, ctx, pool, leaseID); lease.State != "aborted" {
		t.Fatalf("lease is inconsistent: %+v", lease)
	}
}

func TestPostgresRecoverLeaseConcurrentHeartbeat(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 159)
	leaseID := issuanceTestID(9, 159)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 159), "recovery-heartbeat-race", 31)

	var wg sync.WaitGroup
	var heartbeatErr, recoveryErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, heartbeatErr = NewHeartbeatLeaseService(pool).Heartbeat(ctx, HeartbeatLeaseCommand{
			OperationID: operationID, LeaseID: leaseID, OperationFenceGeneration: 1,
			WorkerInstanceID: worker.InstanceID, WorkerID: worker.WorkerID,
			ProcessEpoch: worker.ProcessEpoch,
		})
	}()
	go func() {
		defer wg.Done()
		_, recoveryErr = NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker))
	}()
	wg.Wait()

	if recoveryErr != nil {
		t.Fatalf("recovery: %v", recoveryErr)
	}
	if heartbeatErr == nil || (!errors.Is(heartbeatErr, ErrLeaseExpired) && !errors.Is(heartbeatErr, ErrInvalidLease)) {
		t.Fatalf("unexpected heartbeat error: %v", heartbeatErr)
	}
	if row := readLeaseOperation(t, ctx, pool, operationID); row.State != "uncertain" || row.LeaseID != nil {
		t.Fatalf("operation is inconsistent: %+v", row)
	}
	if lease := readLeaseHeartbeat(t, ctx, pool, leaseID); lease.State != "aborted" {
		t.Fatalf("lease is inconsistent: %+v", lease)
	}
	if count := readLeaseResolvedEvents(t, ctx, pool, leaseID); count != 1 {
		t.Fatalf("lease_resolved events = %d; want 1", count)
	}
}

func TestPostgresRecoverLeaseAllowsReconciliation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 160)
	leaseID := issuanceTestID(9, 160)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 160), "recovery-reconciliation", 31)
	if _, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker)); err != nil {
		t.Fatalf("recover lease: %v", err)
	}

	acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx, AcquireLeaseCommand{
		OperationID: operationID, AttemptKind: AttemptReconciliation,
		WorkerInstanceID: worker.InstanceID, WorkerID: worker.WorkerID,
		ProcessEpoch: worker.ProcessEpoch,
	})
	if err != nil {
		t.Fatalf("reconciliation lease: %v", err)
	}
	if acquired.Operation.State != OperationProcessing || acquired.Operation.FenceGeneration != 2 ||
		acquired.OperationFenceGeneration != 2 || acquired.Attempt.AttemptNumber != 2 ||
		acquired.Attempt.AttemptKind != AttemptReconciliation || acquired.LeaseID == leaseID {
		t.Fatalf("unexpected reconciliation result: %+v", acquired)
	}
}

func TestPostgresRecoverLeaseRejectsIssuanceAndFreesWorker(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 161)
	leaseID := issuanceTestID(9, 161)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 161), "recovery-issuance", 31)
	if _, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker)); err != nil {
		t.Fatalf("recover lease: %v", err)
	}

	_, err := NewAcquireLeaseService(pool).AcquireLease(ctx, AcquireLeaseCommand{
		OperationID: operationID, AttemptKind: AttemptIssuance,
		WorkerInstanceID: worker.InstanceID, WorkerID: worker.WorkerID,
		ProcessEpoch: worker.ProcessEpoch,
	})
	assertRepoError(t, err, ErrOperationNotProcessable)

	if _, err := pool.Exec(ctx, `UPDATE worker_instance SET terminated_at = now() WHERE id = $1::uuid`,
		worker.InstanceID); err != nil {
		t.Fatalf("terminate recovered worker: %v", err)
	}
	var terminated bool
	if err := pool.QueryRow(ctx, `SELECT terminated_at IS NOT NULL FROM worker_instance WHERE id = $1::uuid`,
		worker.InstanceID).Scan(&terminated); err != nil {
		t.Fatal(err)
	}
	if !terminated {
		t.Fatal("worker was not terminated after recovery")
	}
}

func TestPostgresRecoverLeaseFailsClaimedReconciliationRequest(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	worker := seedHeartbeatScope(t, ctx, pool)
	operationID := issuanceTestID(4, 170)
	leaseID := issuanceTestID(9, 170)
	requestID := issuanceTestID(10, 170)
	operatorID := issuanceTestID(6, 170)
	seedRecoverableLease(t, ctx, pool, worker, operationID, leaseID, issuanceTestID(5, 170), "recovery-reconciliation-request", 31)

	_, err := pool.Exec(ctx, `INSERT INTO operator (id, username, password_hash, role, state)
		VALUES ($1::uuid, $2, 'hash', 'operator', 'active')
		ON CONFLICT (id) DO NOTHING`, operatorID, "recovery-operator")
	if err != nil {
		t.Fatalf("seed operator: %v", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO reconciliation_request
		(id, operation_id, requested_by_operator_id, state, claimed_by_worker_instance_id,
		 claimed_by_worker_id, claimed_by_process_epoch, lease_id, requested_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, 'claimed', $4::uuid, $5, $6::uuid, $7::uuid, now())`,
		requestID, operationID, operatorID, worker.InstanceID, worker.WorkerID, worker.ProcessEpoch, leaseID)
	if err != nil {
		t.Fatalf("seed reconciliation request: %v", err)
	}

	if _, err := NewRecoverLeaseService(pool).RecoverLease(ctx, newRecoveryCommand(operationID, leaseID, worker)); err != nil {
		t.Fatalf("recover lease: %v", err)
	}

	var state string
	var finishedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT state, finished_at FROM reconciliation_request WHERE id = $1::uuid`, requestID).Scan(&state, &finishedAt); err != nil {
		t.Fatalf("read reconciliation request: %v", err)
	}
	if state != "failed" || finishedAt == nil {
		t.Fatalf("request state = %s, finished_at = %v; want failed", state, finishedAt)
	}

	row := readLeaseOperation(t, ctx, pool, operationID)
	if row.State != "uncertain" {
		t.Fatalf("operation state = %s; want uncertain", row.State)
	}

	newRequestID := issuanceTestID(10, 171)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	err = NewReconciliationRequestRepository().Create(ctx, tx, ReconciliationRequest{
		ID:                    newRequestID,
		OperationID:           operationID,
		RequestedByOperatorID: operatorID,
		State:                 ReconciliationRequested,
		RequestedAt:           time.Now().UTC(),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create new reconciliation request: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
}
