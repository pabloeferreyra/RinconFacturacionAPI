package issuance

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RecoverLeaseCommand identifies the expired lease candidate and the worker it
// belonged to. All conditions are validated again inside the transaction.
type RecoverLeaseCommand struct {
	OperationID              string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
}

// RecoveredLease is the lease after an automatic recovery.
type RecoveredLease struct {
	ID                       string
	OperationID              string
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	CryptoEnvironment        string
	MKVersion                int64
	OperationFenceGeneration int64
	HeartbeatAt              time.Time
	FinishedAt               time.Time
	State                    string
}

// LeaseRecovery is the result of a successful automatic recovery.
type LeaseRecovery struct {
	Operation Operation
	Attempt   Attempt
	Lease     RecoveredLease
}

type RecoverLeaseService struct {
	pool                   *pgxpool.Pool
	operations             *OperationRepository
	leases                 *LeaseRepository
	attempts               *AttemptRepository
	audit                  *AuditRepository
	reconciliationRequests *ReconciliationRequestRepository
	newID                  func() (string, error)
}

func NewRecoverLeaseService(pool *pgxpool.Pool) *RecoverLeaseService {
	return &RecoverLeaseService{
		pool:                   pool,
		operations:             NewOperationRepository(),
		leases:                 NewLeaseRepository(),
		attempts:               NewAttemptRepository(),
		audit:                  NewAuditRepository(),
		reconciliationRequests: NewReconciliationRequestRepository(),
		newID:                  newOperationUUID,
	}
}

func validateRecoverLeaseCommand(command RecoverLeaseCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.LeaseID) {
		return ErrValidation
	}
	if command.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	if !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) ||
		command.WorkerID == "" {
		return ErrInvalidWorker
	}
	return nil
}

// RecoverLease resolves one expired lease in a single READ COMMITTED
// transaction: the attempt and the operation become uncertain and the lease is
// aborted. A candidate that no longer meets the conditions returns
// ErrLeaseNotRecoverable without changing any row.
func (s *RecoverLeaseService) RecoverLease(ctx context.Context, command RecoverLeaseCommand) (LeaseRecovery, error) {
	if s == nil || s.pool == nil {
		return LeaseRecovery{}, fmt.Errorf("recover lease service is not configured")
	}
	if err := validateRecoverLeaseCommand(command); err != nil {
		return LeaseRecovery{}, err
	}
	auditID, err := s.newID()
	if err != nil {
		return LeaseRecovery{}, fmt.Errorf("generate audit identifier: %w", err)
	}

	var result LeaseRecovery
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if operation.State != OperationProcessing {
			return ErrLeaseNotRecoverable
		}
		if operation.ProcessingLeaseID == nil || *operation.ProcessingLeaseID != command.LeaseID {
			return ErrLeaseNotRecoverable
		}
		if operation.ProcessingFenceGeneration == nil ||
			*operation.ProcessingFenceGeneration != command.OperationFenceGeneration ||
			operation.FenceGeneration != command.OperationFenceGeneration {
			return ErrLeaseNotRecoverable
		}

		lease, err := s.leases.LockForRecovery(ctx, tx, command.OperationID, command.LeaseID)
		if err != nil {
			return err
		}
		if lease.State != "open" ||
			lease.OperationID != command.OperationID ||
			lease.WorkerInstanceID != command.WorkerInstanceID ||
			lease.WorkerID != command.WorkerID ||
			lease.ProcessEpoch != command.ProcessEpoch ||
			lease.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrLeaseNotRecoverable
		}
		if !lease.Expired {
			return ErrLeaseNotRecoverable
		}

		attempt, err := s.attempts.MarkUncertain(ctx, tx,
			command.OperationID, command.LeaseID, command.OperationFenceGeneration)
		if err != nil {
			return err
		}
		if err := s.operations.MarkUncertain(ctx, tx,
			command.OperationID, command.LeaseID, command.OperationFenceGeneration); err != nil {
			return err
		}
		if _, err := s.reconciliationRequests.FailClaimedByRecovery(ctx, tx,
			command.OperationID, command.LeaseID, "lease_recovered",
			"reconciliation lease was recovered"); err != nil {
			return err
		}
		finishedAt, err := s.leases.AbortRecovered(ctx, tx, command.OperationID, command.LeaseID)
		if err != nil {
			return err
		}
		if err := s.audit.InsertLeaseResolved(ctx, tx, LeaseResolvedEvent{
			ID:                auditID,
			OperationID:       command.OperationID,
			LeaseID:           command.LeaseID,
			WorkerInstanceID:  lease.WorkerInstanceID,
			MKVersion:         lease.MKVersion,
			CryptoEnvironment: lease.CryptoEnvironment,
		}); err != nil {
			return err
		}

		updated, err := s.operations.Get(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		result = LeaseRecovery{
			Operation: updated,
			Attempt:   attempt,
			Lease: RecoveredLease{
				ID:                       lease.ID,
				OperationID:              lease.OperationID,
				WorkerInstanceID:         lease.WorkerInstanceID,
				WorkerID:                 lease.WorkerID,
				ProcessEpoch:             lease.ProcessEpoch,
				CryptoEnvironment:        lease.CryptoEnvironment,
				MKVersion:                lease.MKVersion,
				OperationFenceGeneration: lease.OperationFenceGeneration,
				HeartbeatAt:              lease.HeartbeatAt,
				FinishedAt:               finishedAt,
				State:                    "aborted",
			},
		}
		return nil
	})
	if err != nil {
		return LeaseRecovery{}, err
	}
	return result, nil
}

func (s *RecoverLeaseService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
