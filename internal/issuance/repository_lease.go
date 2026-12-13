package issuance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type LeaseRepository struct{}

func NewLeaseRepository() *LeaseRepository {
	return &LeaseRepository{}
}

// AdmissionRequest is the input needed to select and lock the MK, worker,
// worker access and DEK wrapper that admit a processing lease.
type AdmissionRequest struct {
	CredentialID      string
	DEKVersion        int64
	CryptoEnvironment string
	WorkerInstanceID  string
	WorkerID          string
	ProcessEpoch      string
}

// Admission is the locked cryptographic material chosen for the lease.
type Admission struct {
	MKVersion         int64
	CryptoEnvironment string
	DEKWrapperID      int64
}

// Lease is a new processing lease. Its MK fence generation is read from
// mk_lifecycle inside the INSERT so that the numeric(20,0) value never has to be
// converted to a Go integer.
type Lease struct {
	ID                       string
	CryptoEnvironment        string
	MKVersion                int64
	OperationID              string
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	OperationFenceGeneration int64
}

// LockAdmission selects the unique active DEK wrapper for the credential DEK,
// then locks MK, worker instance, termination evidence and worker MK access with
// FOR SHARE, and finally re-locks the wrapper. The order is fixed.
func (r *LeaseRepository) LockAdmission(ctx context.Context, tx pgx.Tx, request AdmissionRequest) (Admission, error) {
	var mkVersion int64
	err := tx.QueryRow(ctx, `SELECT mk_version FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2
		  AND crypto_environment = $3 AND state = 'active'`,
		request.CredentialID, request.DEKVersion, request.CryptoEnvironment).Scan(&mkVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admission{}, ErrWrapperUnavailable
	}
	if err != nil {
		return Admission{}, fmt.Errorf("select active dek wrapper: %w", err)
	}

	var mkState string
	err = tx.QueryRow(ctx, `SELECT state FROM mk_lifecycle
		WHERE crypto_environment = $1 AND mk_version = $2 FOR SHARE`,
		request.CryptoEnvironment, mkVersion).Scan(&mkState)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admission{}, ErrMKUnavailable
	}
	if err != nil {
		return Admission{}, fmt.Errorf("lock mk lifecycle: %w", err)
	}
	if mkState != "active" {
		return Admission{}, ErrMKUnavailable
	}

	var terminatedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT terminated_at FROM worker_instance
		WHERE id = $1::uuid AND worker_id = $2 AND process_epoch = $3::uuid FOR SHARE`,
		request.WorkerInstanceID, request.WorkerID, request.ProcessEpoch).Scan(&terminatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admission{}, ErrInvalidWorker
	}
	if err != nil {
		return Admission{}, fmt.Errorf("lock worker instance: %w", err)
	}
	if terminatedAt != nil {
		return Admission{}, ErrInvalidWorker
	}

	var hasEvidence bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM mk_drain_evidence WHERE process_epoch = $1::uuid
	)`, request.ProcessEpoch).Scan(&hasEvidence)
	if err != nil {
		return Admission{}, fmt.Errorf("check termination evidence: %w", err)
	}
	if hasEvidence {
		return Admission{}, ErrInvalidWorker
	}

	var accessState string
	err = tx.QueryRow(ctx, `SELECT state FROM worker_mk_access
		WHERE worker_instance_id = $1::uuid AND worker_id = $2
		  AND process_epoch = $3::uuid AND crypto_environment = $4 AND mk_version = $5
		FOR SHARE`,
		request.WorkerInstanceID, request.WorkerID, request.ProcessEpoch,
		request.CryptoEnvironment, mkVersion).Scan(&accessState)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admission{}, ErrWorkerUnauthorized
	}
	if err != nil {
		return Admission{}, fmt.Errorf("lock worker mk access: %w", err)
	}
	if accessState != "active" {
		return Admission{}, ErrWorkerUnauthorized
	}

	var wrapperID, wrapperMK int64
	err = tx.QueryRow(ctx, `SELECT id, mk_version FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2
		  AND crypto_environment = $3 AND state = 'active'
		FOR SHARE`, request.CredentialID, request.DEKVersion,
		request.CryptoEnvironment).Scan(&wrapperID, &wrapperMK)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admission{}, ErrWrapperUnavailable
	}
	if err != nil {
		return Admission{}, fmt.Errorf("lock active dek wrapper: %w", err)
	}
	if wrapperMK != mkVersion {
		return Admission{}, ErrWrapperUnavailable
	}

	return Admission{
		MKVersion:         mkVersion,
		CryptoEnvironment: request.CryptoEnvironment,
		DEKWrapperID:      wrapperID,
	}, nil
}

// HeartbeatRequest identifies the lease and worker that renew it.
type HeartbeatRequest struct {
	OperationID              string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
}

// RenewHeartbeat locks the lease belonging to the operation and renews its
// heartbeat with the PostgreSQL clock. The lease is valid while heartbeat_at is
// at most 30 seconds old; the validity check runs inside the conditional
// update, so an expired lease is never renewed. The row lock also serializes
// the renewal with any recovery that holds the operation lock.
func (r *LeaseRepository) RenewHeartbeat(ctx context.Context, tx pgx.Tx, request HeartbeatRequest) (time.Time, error) {
	var state, workerInstanceID, workerID, processEpoch string
	var operationFence int64
	err := tx.QueryRow(ctx, `SELECT state, worker_instance_id::text, worker_id,
		process_epoch::text, operation_fence_generation
		FROM mk_usage_lease
		WHERE id = $1::uuid AND operation_id = $2::uuid
		FOR UPDATE`, request.LeaseID, request.OperationID).Scan(
		&state, &workerInstanceID, &workerID, &processEpoch, &operationFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrInvalidLease
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("lock processing lease: %w", err)
	}
	if state != "open" {
		return time.Time{}, ErrInvalidLease
	}
	if workerInstanceID != request.WorkerInstanceID ||
		workerID != request.WorkerID ||
		processEpoch != request.ProcessEpoch {
		return time.Time{}, ErrInvalidLease
	}
	if operationFence != request.OperationFenceGeneration {
		return time.Time{}, ErrStaleFencing
	}

	tag, err := tx.Exec(ctx, `UPDATE mk_usage_lease
		SET heartbeat_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND operation_id = $2::uuid AND state = 'open'
		  AND worker_instance_id = $3::uuid AND worker_id = $4 AND process_epoch = $5::uuid
		  AND operation_fence_generation = $6
		  AND heartbeat_at >= clock_timestamp() - interval '30 seconds'`,
		request.LeaseID, request.OperationID, request.WorkerInstanceID,
		request.WorkerID, request.ProcessEpoch, request.OperationFenceGeneration)
	if err != nil {
		return time.Time{}, fmt.Errorf("renew lease heartbeat: %w", err)
	}
	switch tag.RowsAffected() {
	case 1:
	case 0:
		// All other conditions were validated under the row lock, so the only
		// remaining cause is that the lease expired while renewing it.
		return time.Time{}, ErrLeaseExpired
	default:
		return time.Time{}, ErrLeaseConflict
	}

	var heartbeatAt time.Time
	if err := tx.QueryRow(ctx, `SELECT heartbeat_at FROM mk_usage_lease WHERE id = $1::uuid`,
		request.LeaseID).Scan(&heartbeatAt); err != nil {
		return time.Time{}, fmt.Errorf("read renewed lease heartbeat: %w", err)
	}
	return heartbeatAt, nil
}

// rowsQuerier runs a read-only query. Both *pgxpool.Pool and pgx.Tx satisfy it.
type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// maxExpiredLeaseLimit caps one watchdog batch.
const maxExpiredLeaseLimit = 100

// ExpiredLeaseCursor points after the last lease of the previous page.
type ExpiredLeaseCursor struct {
	HeartbeatAt time.Time
	LeaseID     string
}

// ExpiredLeaseRequest asks for one page of expired open leases.
type ExpiredLeaseRequest struct {
	Limit  int
	Cursor *ExpiredLeaseCursor
}

// ExpiredLease is one expired lease candidate. It only feeds a later explicit
// recovery, which must validate every condition again inside its transaction.
type ExpiredLease struct {
	ID                       string
	OperationID              string
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	CryptoEnvironment        string
	MKVersion                int64
	OperationFenceGeneration int64
	HeartbeatAt              time.Time
}

const expiredLeaseFirstPageQuery = `SELECT id::text, operation_id::text, worker_instance_id::text,
	worker_id, process_epoch::text, crypto_environment, mk_version,
	operation_fence_generation, heartbeat_at
	FROM mk_usage_lease
	WHERE state = 'open'
	  AND heartbeat_at < clock_timestamp() - interval '30 seconds'
	ORDER BY heartbeat_at, id
	LIMIT $1`

const expiredLeaseNextPageQuery = `SELECT id::text, operation_id::text, worker_instance_id::text,
	worker_id, process_epoch::text, crypto_environment, mk_version,
	operation_fence_generation, heartbeat_at
	FROM mk_usage_lease
	WHERE state = 'open'
	  AND heartbeat_at < clock_timestamp() - interval '30 seconds'
	  AND (heartbeat_at, id) > ($2::timestamptz, $3::uuid)
	ORDER BY heartbeat_at, id
	LIMIT $1`

// ListExpired returns one page of open leases whose heartbeat is older than 30
// seconds. It is a plain read: it takes no locks and changes no rows. The
// expiration boundary is the exact complement of the one used by heartbeat.
func (r *LeaseRepository) ListExpired(ctx context.Context, q rowsQuerier, request ExpiredLeaseRequest) ([]ExpiredLease, error) {
	if request.Limit <= 0 || request.Limit > maxExpiredLeaseLimit {
		return nil, ErrValidation
	}

	var rows pgx.Rows
	var err error
	if request.Cursor == nil {
		rows, err = q.Query(ctx, expiredLeaseFirstPageQuery, request.Limit)
	} else {
		if !validUUID(request.Cursor.LeaseID) || request.Cursor.HeartbeatAt.IsZero() {
			return nil, ErrValidation
		}
		rows, err = q.Query(ctx, expiredLeaseNextPageQuery,
			request.Limit, request.Cursor.HeartbeatAt, request.Cursor.LeaseID)
	}
	if err != nil {
		return nil, fmt.Errorf("list expired leases: %w", err)
	}
	defer rows.Close()

	result := make([]ExpiredLease, 0)
	for rows.Next() {
		var lease ExpiredLease
		if err := rows.Scan(
			&lease.ID, &lease.OperationID, &lease.WorkerInstanceID, &lease.WorkerID,
			&lease.ProcessEpoch, &lease.CryptoEnvironment, &lease.MKVersion,
			&lease.OperationFenceGeneration, &lease.HeartbeatAt,
		); err != nil {
			return nil, fmt.Errorf("scan expired lease: %w", err)
		}
		result = append(result, lease)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate expired leases: %w", err)
	}
	return result, nil
}

// RecoveryLease is the locked lease state needed by an explicit recovery. The
// Expired flag is computed by PostgreSQL after the row lock is acquired.
type RecoveryLease struct {
	ID                       string
	OperationID              string
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	CryptoEnvironment        string
	MKVersion                int64
	OperationFenceGeneration int64
	HeartbeatAt              time.Time
	State                    string
	Expired                  bool
}

// LockForRecovery locks the lease that belongs to the operation. The expiration
// boundary is the same one used by heartbeat and by ListExpired. The caller
// must hold the operation row lock first.
func (r *LeaseRepository) LockForRecovery(ctx context.Context, tx pgx.Tx, operationID, leaseID string) (RecoveryLease, error) {
	return r.lockLease(ctx, tx, operationID, leaseID)
}

// LockForProcessing locks the lease that belongs to a processing operation and
// reports its state, fence and expiration. The caller must hold the operation
// row lock first.
func (r *LeaseRepository) LockForProcessing(ctx context.Context, tx pgx.Tx, operationID, leaseID string) (RecoveryLease, error) {
	return r.lockLease(ctx, tx, operationID, leaseID)
}

func (r *LeaseRepository) lockLease(ctx context.Context, tx pgx.Tx, operationID, leaseID string) (RecoveryLease, error) {
	var lease RecoveryLease
	err := tx.QueryRow(ctx, `SELECT id::text, operation_id::text, worker_instance_id::text,
		worker_id, process_epoch::text, crypto_environment, mk_version,
		operation_fence_generation, heartbeat_at, state,
		heartbeat_at < clock_timestamp() - interval '30 seconds'
		FROM mk_usage_lease
		WHERE id = $1::uuid AND operation_id = $2::uuid
		FOR UPDATE`, leaseID, operationID).Scan(
		&lease.ID, &lease.OperationID, &lease.WorkerInstanceID, &lease.WorkerID,
		&lease.ProcessEpoch, &lease.CryptoEnvironment, &lease.MKVersion,
		&lease.OperationFenceGeneration, &lease.HeartbeatAt, &lease.State, &lease.Expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryLease{}, ErrLeaseNotRecoverable
	}
	if err != nil {
		return RecoveryLease{}, fmt.Errorf("lock lease for recovery: %w", err)
	}
	return lease, nil
}

// AbortRecovered closes an open lease as aborted. It does not touch stalled_at,
// resolved_by or resolution_evidence_ref.
func (r *LeaseRepository) AbortRecovered(ctx context.Context, tx pgx.Tx, operationID, leaseID string) (time.Time, error) {
	tag, err := tx.Exec(ctx, `UPDATE mk_usage_lease
		SET state = 'aborted', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND operation_id = $2::uuid AND state = 'open'`,
		leaseID, operationID)
	if err != nil {
		return time.Time{}, fmt.Errorf("abort recovered lease: %w", err)
	}
	switch tag.RowsAffected() {
	case 1:
	case 0:
		return time.Time{}, ErrLeaseNotRecoverable
	default:
		return time.Time{}, ErrLeaseConflict
	}

	var finishedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT finished_at FROM mk_usage_lease WHERE id = $1::uuid`,
		leaseID).Scan(&finishedAt); err != nil {
		return time.Time{}, fmt.Errorf("read aborted lease: %w", err)
	}
	return finishedAt, nil
}

func (r *LeaseRepository) Create(ctx context.Context, tx pgx.Tx, lease Lease) error {
	tag, err := tx.Exec(ctx, `INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, operation_fence_generation,
		 started_at, heartbeat_at, state)
		SELECT $1::uuid, $2, mk.mk_version, $3::uuid, $4::uuid, $5, $6::uuid,
		       mk.fence_generation, $7, clock_timestamp(), clock_timestamp(), 'open'
		FROM mk_lifecycle mk
		WHERE mk.crypto_environment = $2 AND mk.mk_version = $8 AND mk.state = 'active'`,
		lease.ID, lease.CryptoEnvironment, lease.OperationID, lease.WorkerInstanceID,
		lease.WorkerID, lease.ProcessEpoch, lease.OperationFenceGeneration, lease.MKVersion)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrMKUnavailable
	}
	return nil
}
