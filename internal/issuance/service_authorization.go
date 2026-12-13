package issuance

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuthorizeInvoiceCommand identifies the processing lease and the authorized
// attempt that persist one invoice.
type AuthorizeInvoiceCommand struct {
	OperationID              string
	AttemptID                string
	LeaseID                  string
	OperationFenceGeneration int64
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	Invoice                  Invoice
	ARCAResultCode           string
	ARCAResultMessage        string
	ResponseHash             []byte
	ReconciliationRequestID  string
}

// AuthorizedInvoice is the persisted invoice and the finished operation.
type AuthorizedInvoice struct {
	Invoice   Invoice
	Operation Operation
}

type AuthorizeInvoiceService struct {
	pool                   *pgxpool.Pool
	operations             *OperationRepository
	leases                 *LeaseRepository
	attempts               *AttemptRepository
	invoices               *InvoiceRepository
	audit                  *AuditRepository
	reconciliationRequests *ReconciliationRequestRepository
	newID                  func() (string, error)
}

func NewAuthorizeInvoiceService(pool *pgxpool.Pool) *AuthorizeInvoiceService {
	return &AuthorizeInvoiceService{
		pool:                   pool,
		operations:             NewOperationRepository(),
		leases:                 NewLeaseRepository(),
		attempts:               NewAttemptRepository(),
		invoices:               NewInvoiceRepository(),
		audit:                  NewAuditRepository(),
		reconciliationRequests: NewReconciliationRequestRepository(),
		newID:                  newOperationUUID,
	}
}

func validateAuthorizeInvoiceCommand(command AuthorizeInvoiceCommand) error {
	if !validUUID(command.OperationID) || !validUUID(command.AttemptID) ||
		!validUUID(command.LeaseID) || !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) || !validUUID(command.Invoice.ID) {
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

func validateAuthorizedInvoice(invoice Invoice, operation Operation) error {
	if invoice.TenantID != operation.TenantID ||
		invoice.ApplicationID != operation.ApplicationID ||
		invoice.FiscalCredentialID != operation.FiscalCredentialID ||
		invoice.ARCAEnvironment != operation.ARCAEnvironment ||
		invoice.PosNumber != operation.PosNumber ||
		invoice.CbteType != operation.CbteType ||
		invoice.IssueDate.Format("2006-01-02") != operation.IssueDate.Format("2006-01-02") {
		return ErrInvalidReference
	}
	if operation.IssuerCUIT != "" && invoice.IssuerCUIT != operation.IssuerCUIT {
		return ErrInvalidReference
	}
	if operation.CbteNumber == nil {
		return ErrNumberNotAssigned
	}
	if invoice.CbteNumber != *operation.CbteNumber {
		return ErrInvalidReference
	}
	return nil
}

// Authorize persists one invoice and finishes its operation in a single READ
// COMMITTED transaction. The flow follows the global lock order: operation,
// lease, attempt, invoice, audit. The operation never becomes authorized
// without a persisted invoice, and a late worker result can no longer confirm
// the operation after it finished.
func (s *AuthorizeInvoiceService) Authorize(ctx context.Context, command AuthorizeInvoiceCommand) (AuthorizedInvoice, error) {
	if s == nil || s.pool == nil {
		return AuthorizedInvoice{}, ErrOperationNotFound
	}
	if command.Invoice.ID == "" {
		id, err := s.newID()
		if err != nil {
			return AuthorizedInvoice{}, err
		}
		command.Invoice.ID = id
	}
	if err := validateAuthorizeInvoiceCommand(command); err != nil {
		return AuthorizedInvoice{}, err
	}
	auditID, err := s.newID()
	if err != nil {
		return AuthorizedInvoice{}, err
	}
	leaseResolvedAuditID, err := s.newID()
	if err != nil {
		return AuthorizedInvoice{}, err
	}

	var result AuthorizedInvoice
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
		if lease.State != "open" {
			return ErrInvalidLease
		}
		if lease.Expired {
			return ErrLeaseExpired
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
		if attempt.Status == AttemptStarted {
			resultCode := command.ARCAResultCode
			if resultCode == "" {
				resultCode = "A"
			}
			msg := command.ARCAResultMessage
			attemptUpdate := attempt
			attemptUpdate.Status = AttemptARCAAuthorized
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
			attempt = attemptUpdate
		} else if attempt.Status != AttemptARCAAuthorized || attempt.FinishedAt == nil {
			return ErrInvoiceNotAuthorized
		}
		if attempt.ProcessingLeaseID == nil || *attempt.ProcessingLeaseID != command.LeaseID ||
			attempt.OperationFenceGeneration == nil ||
			*attempt.OperationFenceGeneration != command.OperationFenceGeneration {
			return ErrInvalidLease
		}

		invoice := command.Invoice
		invoice.OperationID = operation.ID
		invoice.AttemptID = attempt.ID
		if err := validateAuthorizedInvoice(invoice, operation); err != nil {
			return err
		}
		if err := ValidateInvoice(invoice); err != nil {
			return err
		}
		if err := s.invoices.Create(ctx, tx, invoice); err != nil {
			return err
		}

		// The lease identity is cleared only after the invoice is written.
		if err := s.operations.FinishFenced(ctx, tx, operation.ID, command.LeaseID,
			command.OperationFenceGeneration, OperationAuthorized, nil, nil); err != nil {
			return err
		}
		if _, err := s.leases.AbortRecovered(ctx, tx, operation.ID, command.LeaseID); err != nil {
			return err
		}
		if err := s.audit.InsertInvoiceAuthorized(ctx, tx, InvoiceAuthorizedEvent{
			ID:                auditID,
			OperationID:       operation.ID,
			LeaseID:           command.LeaseID,
			WorkerInstanceID:  command.WorkerInstanceID,
			MKVersion:         lease.MKVersion,
			CryptoEnvironment: lease.CryptoEnvironment,
			CredentialID:      operation.FiscalCredentialID,
		}); err != nil {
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
		if command.ReconciliationRequestID != "" {
			if err := s.reconciliationRequests.Complete(ctx, tx, command.ReconciliationRequestID, "authorized"); err != nil {
				return err
			}
		}

		updated, err := s.operations.Get(ctx, tx, operation.ID)
		if err != nil {
			return err
		}
		result = AuthorizedInvoice{Invoice: invoice, Operation: updated}
		return nil
	})
	if err != nil {
		return AuthorizedInvoice{}, err
	}
	return result, nil
}

func (s *AuthorizeInvoiceService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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
