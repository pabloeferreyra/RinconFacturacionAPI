package issuance

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RejectInvoiceCommand identifies a confirmed ARCA rejection and the ARCA
// result to persist before the operation becomes rejected.
type RejectInvoiceCommand struct {
	OperationID              string
	AttemptID                string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string

	ARCAResultCode    string
	ARCAResultMessage string
	ResponseHash      []byte
}

// RejectedInvoice is the finished operation after a confirmed rejection.
type RejectedInvoice struct {
	Operation Operation
}

type RejectInvoiceService struct {
	pool       *pgxpool.Pool
	operations *OperationRepository
	leases     *LeaseRepository
	attempts   *AttemptRepository
	audit      *AuditRepository
	newID      func() (string, error)
}

func NewRejectInvoiceService(pool *pgxpool.Pool) *RejectInvoiceService {
	return &RejectInvoiceService{
		pool:       pool,
		operations: NewOperationRepository(),
		leases:     NewLeaseRepository(),
		attempts:   NewAttemptRepository(),
		audit:      NewAuditRepository(),
		newID:      newOperationUUID,
	}
}

// NewRejectOperationService is an alias constructor.
func NewRejectOperationService(pool *pgxpool.Pool) *RejectInvoiceService {
	return NewRejectInvoiceService(pool)
}

func validateRejectInvoiceCommand(command RejectInvoiceCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.AttemptID) ||
		!validUUID(command.LeaseID) || !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) {
		return ErrValidation
	}
	if command.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	if strings.TrimSpace(command.WorkerID) == "" {
		return ErrInvalidWorker
	}
	return nil
}

// Reject persists the attempt result and moves the operation to rejected in one
// transaction, closing the lease and recording the audit event.
func (s *RejectInvoiceService) Reject(ctx context.Context, command RejectInvoiceCommand) (RejectedInvoice, error) {
	if s == nil || s.pool == nil {
		return RejectedInvoice{}, ErrOperationNotFound
	}
	if err := validateRejectInvoiceCommand(command); err != nil {
		return RejectedInvoice{}, err
	}
	leaseResolvedAuditID, err := s.newID()
	if err != nil {
		return RejectedInvoice{}, err
	}

	var result RejectedInvoice
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if operation.State != OperationProcessing {
			return ErrOperationNotProcessable
		}
		if operation.ProcessingLeaseID == nil || *operation.ProcessingLeaseID != command.LeaseID ||
			operation.ProcessingFenceGeneration == nil ||
			*operation.ProcessingFenceGeneration != command.OperationFenceGeneration ||
			operation.FenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}

		lease, err := s.leases.LockForProcessing(ctx, tx, command.OperationID, command.LeaseID)
		if err != nil {
			return err
		}
		if lease.State != "open" || lease.Expired {
			return ErrInvalidLease
		}
		if lease.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}
		if lease.WorkerInstanceID != command.WorkerInstanceID ||
			lease.WorkerID != command.WorkerID ||
			lease.ProcessEpoch != command.ProcessEpoch {
			return ErrInvalidLease
		}

		attempt, err := s.attempts.LockByOperationAndID(ctx, tx, command.OperationID, command.AttemptID)
		if err != nil {
			return err
		}
		if attempt.Status != AttemptStarted {
			return ErrAttemptFinished
		}
		if attempt.ProcessingLeaseID == nil || *attempt.ProcessingLeaseID != command.LeaseID ||
			attempt.OperationFenceGeneration == nil ||
			*attempt.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrInvalidLease
		}

		finished := attempt.StartedAt
		_ = finished
		now := attempt.StartedAt
		_ = now
		// Persist the attempt result.
		resultCode := command.ARCAResultCode
		if resultCode == "" {
			resultCode = "R"
		}
		msg := command.ARCAResultMessage
		attemptUpdate := attempt
		attemptUpdate.Status = AttemptARCARejected
		attemptUpdate.ARCAResultCode = &resultCode
		if msg != "" {
			attemptUpdate.ARCAResultMessage = &msg
		}
		attemptUpdate.ResponseHash = command.ResponseHash
		fin := time.Now().UTC()
		attemptUpdate.FinishedAt = &fin
		if err := s.attempts.UpdateResult(ctx, tx, attemptUpdate); err != nil {
			return err
		}

		var opErrCode, opErrMsg *string
		if command.ARCAResultCode != "" {
			c := command.ARCAResultCode
			opErrCode = &c
		}
		if command.ARCAResultMessage != "" {
			m := command.ARCAResultMessage
			opErrMsg = &m
		}
		if err := s.operations.FinishFenced(ctx, tx, operation.ID, command.LeaseID,
			command.OperationFenceGeneration, OperationRejected, opErrCode, opErrMsg); err != nil {
			return err
		}
		if _, err := s.leases.AbortRecovered(ctx, tx, operation.ID, command.LeaseID); err != nil {
			return err
		}
		if err := s.audit.InsertLeaseResolved(ctx, tx, LeaseResolvedEvent{
			ID:                leaseResolvedAuditID,
			OperationID:       operation.ID,
			LeaseID:           command.LeaseID,
			WorkerInstanceID:  lease.WorkerInstanceID,
			MKVersion:         lease.MKVersion,
			CryptoEnvironment: lease.CryptoEnvironment,
		}); err != nil {
			return err
		}

		updated, err := s.operations.Get(ctx, tx, operation.ID)
		if err != nil {
			return err
		}
		result = RejectedInvoice{Operation: updated}
		return nil
	})
	if err != nil {
		return RejectedInvoice{}, err
	}
	return result, nil
}

func (s *RejectInvoiceService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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

// UncertainInvoiceCommand identifies an uncertain result.
type UncertainInvoiceCommand struct {
	OperationID              string
	AttemptID                string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	ReconciliationRequestID  string
}

type UncertainInvoice struct {
	Operation Operation
}

type UncertainInvoiceService struct {
	pool                   *pgxpool.Pool
	operations             *OperationRepository
	leases                 *LeaseRepository
	attempts               *AttemptRepository
	audit                  *AuditRepository
	reconciliationRequests *ReconciliationRequestRepository
	newID                  func() (string, error)
}

func NewUncertainInvoiceService(pool *pgxpool.Pool) *UncertainInvoiceService {
	return &UncertainInvoiceService{
		pool:       pool,
		operations: NewOperationRepository(),
		leases:     NewLeaseRepository(),
		attempts:   NewAttemptRepository(),
		audit:      NewAuditRepository(),
		newID:      newOperationUUID,
	}
}

// Aliases
func NewMarkUncertainService(pool *pgxpool.Pool) *UncertainInvoiceService {
	return NewUncertainInvoiceService(pool)
}

func validateUncertainInvoiceCommand(command UncertainInvoiceCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.AttemptID) ||
		!validUUID(command.LeaseID) || !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) {
		return ErrValidation
	}
	if command.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	if strings.TrimSpace(command.WorkerID) == "" {
		return ErrInvalidWorker
	}
	return nil
}

func (s *UncertainInvoiceService) MarkUncertain(ctx context.Context, command UncertainInvoiceCommand) (UncertainInvoice, error) {
	return s.FinalizeUncertain(ctx, command)
}

func (s *UncertainInvoiceService) FinalizeUncertain(ctx context.Context, command UncertainInvoiceCommand) (UncertainInvoice, error) {
	if s == nil || s.pool == nil {
		return UncertainInvoice{}, ErrOperationNotFound
	}
	if err := validateUncertainInvoiceCommand(command); err != nil {
		return UncertainInvoice{}, err
	}
	auditID, err := s.newID()
	if err != nil {
		return UncertainInvoice{}, err
	}

	var result UncertainInvoice
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if operation.State != OperationProcessing {
			return ErrOperationNotProcessable
		}
		if operation.ProcessingLeaseID == nil || *operation.ProcessingLeaseID != command.LeaseID ||
			operation.ProcessingFenceGeneration == nil ||
			*operation.ProcessingFenceGeneration != command.OperationFenceGeneration ||
			operation.FenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}

		lease, err := s.leases.LockForProcessing(ctx, tx, command.OperationID, command.LeaseID)
		if err != nil {
			return err
		}
		if lease.State != "open" || lease.Expired {
			return ErrInvalidLease
		}
		if lease.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}
		if lease.WorkerInstanceID != command.WorkerInstanceID ||
			lease.WorkerID != command.WorkerID ||
			lease.ProcessEpoch != command.ProcessEpoch {
			return ErrInvalidLease
		}

		if _, err := s.attempts.MarkUncertain(ctx, tx, command.OperationID, command.LeaseID, command.OperationFenceGeneration); err != nil {
			return err
		}
		if err := s.operations.MarkUncertain(ctx, tx, command.OperationID, command.LeaseID, command.OperationFenceGeneration); err != nil {
			return err
		}
		if _, err := s.leases.AbortRecovered(ctx, tx, command.OperationID, command.LeaseID); err != nil {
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
		if command.ReconciliationRequestID != "" {
			if err := s.reconciliationRequests.Complete(ctx, tx, command.ReconciliationRequestID, "uncertain"); err != nil {
				return err
			}
		}

		updated, err := s.operations.Get(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		result = UncertainInvoice{Operation: updated}
		return nil
	})
	if err != nil {
		return UncertainInvoice{}, err
	}
	return result, nil
}

func (s *UncertainInvoiceService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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

// TransportFailedCommand identifies a demonstrated pre-transmission failure.
type TransportFailedCommand struct {
	OperationID              string
	AttemptID                string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	ReconciliationRequestID  string

	ErrorCode    string
	ErrorMessage string
	ResponseHash []byte
}

type TransportFailedResult struct {
	Operation Operation
}

type TransportFailedService struct {
	pool                   *pgxpool.Pool
	operations             *OperationRepository
	leases                 *LeaseRepository
	attempts               *AttemptRepository
	audit                  *AuditRepository
	reconciliationRequests *ReconciliationRequestRepository
	newID                  func() (string, error)
}

func NewTransportFailedService(pool *pgxpool.Pool) *TransportFailedService {
	return &TransportFailedService{
		pool:                   pool,
		operations:             NewOperationRepository(),
		leases:                 NewLeaseRepository(),
		attempts:               NewAttemptRepository(),
		audit:                  NewAuditRepository(),
		reconciliationRequests: NewReconciliationRequestRepository(),
		newID:                  newOperationUUID,
	}
}

// Aliases for transport failure service.
func NewTransportFailedInvoiceService(pool *pgxpool.Pool) *TransportFailedService {
	return NewTransportFailedService(pool)
}

func NewTransportFailureService(pool *pgxpool.Pool) *TransportFailedService {
	return NewTransportFailedService(pool)
}

func validateTransportFailedCommand(command TransportFailedCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.AttemptID) ||
		!validUUID(command.LeaseID) || !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) {
		return ErrValidation
	}
	if command.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	if strings.TrimSpace(command.WorkerID) == "" {
		return ErrInvalidWorker
	}
	return nil
}

func (s *TransportFailedService) Finalize(ctx context.Context, command TransportFailedCommand) (TransportFailedResult, error) {
	return s.FinalizeTransportFailed(ctx, command)
}

func (s *TransportFailedService) FinalizeTransportFailed(ctx context.Context, command TransportFailedCommand) (TransportFailedResult, error) {
	if s == nil || s.pool == nil {
		return TransportFailedResult{}, ErrOperationNotFound
	}
	if err := validateTransportFailedCommand(command); err != nil {
		return TransportFailedResult{}, err
	}
	auditID, err := s.newID()
	if err != nil {
		return TransportFailedResult{}, err
	}

	var result TransportFailedResult
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if operation.State != OperationProcessing {
			return ErrOperationNotProcessable
		}
		if operation.ProcessingLeaseID == nil || *operation.ProcessingLeaseID != command.LeaseID ||
			operation.ProcessingFenceGeneration == nil ||
			*operation.ProcessingFenceGeneration != command.OperationFenceGeneration ||
			operation.FenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}

		lease, err := s.leases.LockForProcessing(ctx, tx, command.OperationID, command.LeaseID)
		if err != nil {
			return err
		}
		if lease.State != "open" || lease.Expired {
			return ErrInvalidLease
		}
		if lease.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrStaleFencing
		}
		if lease.WorkerInstanceID != command.WorkerInstanceID ||
			lease.WorkerID != command.WorkerID ||
			lease.ProcessEpoch != command.ProcessEpoch {
			return ErrInvalidLease
		}

		attempt, err := s.attempts.LockByOperationAndID(ctx, tx, command.OperationID, command.AttemptID)
		if err != nil {
			return err
		}
		if attempt.Status != AttemptStarted {
			return ErrAttemptFinished
		}
		if attempt.ProcessingLeaseID == nil || *attempt.ProcessingLeaseID != command.LeaseID ||
			attempt.OperationFenceGeneration == nil ||
			*attempt.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrInvalidLease
		}

		// Mark attempt transport_failed.
		var codePtr, msgPtr *string
		if command.ErrorCode != "" {
			c := command.ErrorCode
			codePtr = &c
		}
		if command.ErrorMessage != "" {
			m := command.ErrorMessage
			msgPtr = &m
		}
		attemptUpdate := attempt
		attemptUpdate.Status = AttemptTransportFailed
		attemptUpdate.TransportErrorCode = codePtr
		attemptUpdate.TransportErrorMessage = msgPtr
		attemptUpdate.ResponseHash = command.ResponseHash
		fin := time.Now().UTC()
		attemptUpdate.FinishedAt = &fin
		if err := s.attempts.UpdateResult(ctx, tx, attemptUpdate); err != nil {
			return err
		}

		var errCodePtr, errMsgPtr *string
		if command.ErrorCode != "" {
			c := command.ErrorCode
			errCodePtr = &c
		}
		if command.ErrorMessage != "" {
			m := command.ErrorMessage
			errMsgPtr = &m
		}
		if err := s.operations.MarkPendingTransportFailed(ctx, tx, command.OperationID, command.LeaseID,
			command.OperationFenceGeneration, errCodePtr, errMsgPtr); err != nil {
			return err
		}
		if _, err := s.leases.AbortRecovered(ctx, tx, command.OperationID, command.LeaseID); err != nil {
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
		if command.ReconciliationRequestID != "" {
			if err := s.reconciliationRequests.Fail(ctx, tx, command.ReconciliationRequestID, command.ErrorCode, command.ErrorMessage); err != nil {
				return err
			}
		}

		updated, err := s.operations.Get(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		result = TransportFailedResult{Operation: updated}
		return nil
	})
	if err != nil {
		return TransportFailedResult{}, err
	}
	return result, nil
}

func (s *TransportFailedService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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

// Aliases for reject service method names.
func (s *RejectInvoiceService) RejectInvoice(ctx context.Context, command RejectInvoiceCommand) (RejectedInvoice, error) {
	return s.Reject(ctx, command)
}

func (s *RejectInvoiceService) FinalizeRejected(ctx context.Context, command RejectInvoiceCommand) (RejectedInvoice, error) {
	return s.Reject(ctx, command)
}

func (s *UncertainInvoiceService) Uncertain(ctx context.Context, command UncertainInvoiceCommand) (UncertainInvoice, error) {
	return s.FinalizeUncertain(ctx, command)
}

func (s *TransportFailedService) TransportFailed(ctx context.Context, command TransportFailedCommand) (TransportFailedResult, error) {
	return s.FinalizeTransportFailed(ctx, command)
}
