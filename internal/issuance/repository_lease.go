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
