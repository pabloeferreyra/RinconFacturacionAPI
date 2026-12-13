package issuance

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CryptoUseRequest is the complete lease identity required before a worker may
// use MK material or deliver plaintext.
type CryptoUseRequest struct {
	OperationID              string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	CryptoEnvironment        string
	MKVersion                int64
}

type CryptoUseGuardService struct {
	pool *pgxpool.Pool
}

func NewCryptoUseGuardService(pool *pgxpool.Pool) *CryptoUseGuardService {
	return &CryptoUseGuardService{pool: pool}
}

func validateCryptoUseRequest(request CryptoUseRequest) error {
	if !validUUID(request.OperationID) || !validUUID(request.LeaseID) ||
		!validUUID(request.WorkerInstanceID) || !validUUID(request.ProcessEpoch) ||
		strings.TrimSpace(request.WorkerID) == "" ||
		strings.TrimSpace(request.CryptoEnvironment) == "" {
		return ErrValidation
	}
	if request.OperationFenceGeneration <= 0 || request.MKVersion <= 0 {
		return ErrStaleFencing
	}
	return nil
}

// Check implements the approved D3 guard. It takes the row locks in the global
// order operation -> mk_lifecycle -> worker_instance -> worker_mk_access ->
// lease, validates ownership, worker access and fencing, and renews the
// heartbeat in the same short transaction. No crypto work runs while the
// transaction is open.
func (s *CryptoUseGuardService) Check(ctx context.Context, request CryptoUseRequest) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("crypto use guard is not configured")
	}
	if err := validateCryptoUseRequest(request); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var operationState string
	var operationFence int64
	var processingLease *string
	var processingFence *int64
	err = tx.QueryRow(ctx, `SELECT state, fence_generation,
		processing_lease_id::text, processing_fence_generation
		FROM invoice_operation WHERE id = $1::uuid FOR UPDATE`,
		request.OperationID).Scan(&operationState, &operationFence, &processingLease, &processingFence)
	if err == pgx.ErrNoRows {
		return ErrInvalidLease
	}
	if err != nil {
		return fmt.Errorf("lock operation ownership: %w", err)
	}
	if operationState != string(OperationProcessing) || processingLease == nil ||
		*processingLease != request.LeaseID || processingFence == nil ||
		*processingFence != request.OperationFenceGeneration ||
		operationFence != request.OperationFenceGeneration {
		return ErrStaleFencing
	}

	var mkState, mkFenceText string
	err = tx.QueryRow(ctx, `SELECT state, fence_generation::text
		FROM mk_lifecycle
		WHERE crypto_environment = $1 AND mk_version = $2
		FOR SHARE`, request.CryptoEnvironment, request.MKVersion).Scan(&mkState, &mkFenceText)
	if err == pgx.ErrNoRows {
		return ErrMKUnavailable
	}
	if err != nil {
		return fmt.Errorf("lock mk lifecycle: %w", err)
	}

	var terminatedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT terminated_at FROM worker_instance
		WHERE id = $1::uuid AND worker_id = $2 AND process_epoch = $3::uuid
		FOR SHARE`, request.WorkerInstanceID, request.WorkerID, request.ProcessEpoch).Scan(&terminatedAt)
	if err == pgx.ErrNoRows {
		return ErrInvalidWorker
	}
	if err != nil {
		return fmt.Errorf("read worker instance: %w", err)
	}
	if terminatedAt != nil {
		return ErrInvalidWorker
	}

	var hasEvidence bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM mk_drain_evidence WHERE process_epoch = $1::uuid
	)`, request.ProcessEpoch).Scan(&hasEvidence); err != nil {
		return fmt.Errorf("read termination evidence: %w", err)
	}
	if hasEvidence {
		return ErrInvalidWorker
	}

	var accessState string
	err = tx.QueryRow(ctx, `SELECT state FROM worker_mk_access
		WHERE worker_instance_id = $1::uuid AND worker_id = $2
		  AND process_epoch = $3::uuid AND crypto_environment = $4 AND mk_version = $5
		FOR SHARE`,
		request.WorkerInstanceID, request.WorkerID, request.ProcessEpoch,
		request.CryptoEnvironment, request.MKVersion).Scan(&accessState)
	if err == pgx.ErrNoRows {
		return ErrWorkerUnauthorized
	}
	if err != nil {
		return fmt.Errorf("read worker MK access: %w", err)
	}
	if accessState != "active" {
		return ErrWorkerUnauthorized
	}

	var leaseState, leaseWorkerInstance, leaseWorkerID, leaseProcessEpoch string
	var leaseEnvironment string
	var leaseMKVersion int64
	var leaseFenceText string
	var leaseOperationFence *int64
	var heartbeatFresh bool
	err = tx.QueryRow(ctx, `SELECT state, worker_instance_id::text, worker_id,
		process_epoch::text, crypto_environment, mk_version,
		fence_generation::text, operation_fence_generation,
		heartbeat_at >= clock_timestamp() - interval '30 seconds'
		FROM mk_usage_lease
		WHERE id = $1::uuid AND operation_id = $2::uuid
		FOR UPDATE`, request.LeaseID, request.OperationID).Scan(
		&leaseState, &leaseWorkerInstance, &leaseWorkerID, &leaseProcessEpoch,
		&leaseEnvironment, &leaseMKVersion, &leaseFenceText, &leaseOperationFence, &heartbeatFresh)
	if err == pgx.ErrNoRows {
		return ErrInvalidLease
	}
	if err != nil {
		return fmt.Errorf("lock processing lease: %w", err)
	}
	if leaseState != "open" {
		return ErrInvalidLease
	}
	if !heartbeatFresh {
		return ErrLeaseExpired
	}
	if leaseWorkerInstance != request.WorkerInstanceID ||
		leaseWorkerID != request.WorkerID ||
		leaseProcessEpoch != request.ProcessEpoch {
		return ErrInvalidLease
	}
	if leaseEnvironment != request.CryptoEnvironment || leaseMKVersion != request.MKVersion {
		return ErrInvalidLease
	}
	if leaseOperationFence == nil || *leaseOperationFence != request.OperationFenceGeneration {
		return ErrStaleFencing
	}

	mkFence, mkErr := strconv.ParseUint(mkFenceText, 10, 64)
	leaseFence, leaseErr := strconv.ParseUint(leaseFenceText, 10, 64)
	if mkErr != nil || leaseErr != nil {
		return ErrMKUnavailable
	}
	switch mkState {
	case "active":
		if leaseFence != mkFence {
			return ErrStaleFencing
		}
	case "retiring":
		if mkFence <= 1 || leaseFence != mkFence-1 {
			return ErrStaleFencing
		}
	default:
		return ErrMKUnavailable
	}

	tag, err := tx.Exec(ctx, `UPDATE mk_usage_lease
		SET heartbeat_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND operation_id = $2::uuid AND state = 'open'
		  AND worker_instance_id = $3::uuid AND worker_id = $4 AND process_epoch = $5::uuid
		  AND crypto_environment = $6 AND mk_version = $7
		  AND operation_fence_generation = $8`,
		request.LeaseID, request.OperationID, request.WorkerInstanceID,
		request.WorkerID, request.ProcessEpoch, request.CryptoEnvironment,
		request.MKVersion, request.OperationFenceGeneration)
	if err != nil {
		return fmt.Errorf("renew guarded heartbeat: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrInvalidLease
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return nil
}
