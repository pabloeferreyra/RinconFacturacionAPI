package issuance

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HeartbeatLeaseCommand identifies the lease, the operation fence and the worker
// that ask to renew a processing lease.
type HeartbeatLeaseCommand struct {
	OperationID              string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
}

// LeaseHeartbeat is the result of a successful renewal.
type LeaseHeartbeat struct {
	OperationID string
	LeaseID     string
	HeartbeatAt time.Time
}

type HeartbeatLeaseService struct {
	pool       *pgxpool.Pool
	operations *OperationRepository
	leases     *LeaseRepository
}

func NewHeartbeatLeaseService(pool *pgxpool.Pool) *HeartbeatLeaseService {
	return &HeartbeatLeaseService{
		pool:       pool,
		operations: NewOperationRepository(),
		leases:     NewLeaseRepository(),
	}
}

func validateHeartbeatLeaseCommand(command HeartbeatLeaseCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.LeaseID) {
		return ErrValidation
	}
	if command.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	if !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) ||
		strings.TrimSpace(command.WorkerID) == "" {
		return ErrInvalidWorker
	}
	return nil
}

// Heartbeat renews the heartbeat of one processing lease in a single READ
// COMMITTED transaction. The operation is locked first so that a concurrent
// recovery and a heartbeat cannot interleave.
func (s *HeartbeatLeaseService) Heartbeat(ctx context.Context, command HeartbeatLeaseCommand) (LeaseHeartbeat, error) {
	if s == nil || s.pool == nil {
		return LeaseHeartbeat{}, fmt.Errorf("heartbeat lease service is not configured")
	}
	if err := validateHeartbeatLeaseCommand(command); err != nil {
		return LeaseHeartbeat{}, err
	}

	var result LeaseHeartbeat
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if operation.State != OperationProcessing {
			return ErrInvalidLease
		}
		if operation.ProcessingLeaseID == nil || *operation.ProcessingLeaseID != command.LeaseID {
			return ErrInvalidLease
		}
		if operation.ProcessingFenceGeneration == nil ||
			*operation.ProcessingFenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}
		if *operation.ProcessingFenceGeneration != operation.FenceGeneration {
			return ErrStaleFencing
		}

		heartbeatAt, err := s.leases.RenewHeartbeat(ctx, tx, HeartbeatRequest{
			OperationID:              command.OperationID,
			LeaseID:                  command.LeaseID,
			OperationFenceGeneration: command.OperationFenceGeneration,
			WorkerInstanceID:         command.WorkerInstanceID,
			WorkerID:                 command.WorkerID,
			ProcessEpoch:             command.ProcessEpoch,
		})
		if err != nil {
			return err
		}
		result = LeaseHeartbeat{
			OperationID: command.OperationID,
			LeaseID:     command.LeaseID,
			HeartbeatAt: heartbeatAt,
		}
		return nil
	})
	if err != nil {
		return LeaseHeartbeat{}, err
	}
	return result, nil
}

func (s *HeartbeatLeaseService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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
