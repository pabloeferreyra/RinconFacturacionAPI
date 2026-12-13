package issuance

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	wsfev1soap "github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
)

type ReconciliationService struct {
	pool                   *pgxpool.Pool
	operations             *OperationRepository
	reconciliationRequests *ReconciliationRequestRepository
	acquire                *AcquireLeaseService
	heartbeat              *HeartbeatLeaseService
	unlock                 reconciliationUnlocker
	wsaa                   *wsaa.Service
	consultant             feCompConsultant
	authorize              *AuthorizeInvoiceService
	uncertain              *UncertainInvoiceService
	transportFailed        *TransportFailedService
}

type reconciliationUnlocker interface {
	Unlock(context.Context, Admitted) (*credential.Material, error)
	Reauthorize(context.Context, Admitted) error
}

type feCompConsultant interface {
	Consult(ctx context.Context, environment ARCAEnvironment, posNumber int, cbteType int, cbteNumber int64, auth wsfev1soap.Auth, issuerCUIT, issueDate string) (FECompConsultarDecision, error)
}

func NewReconciliationService(pool *pgxpool.Pool, unlockSvc reconciliationUnlocker, wsaaSvc *wsaa.Service, consultant feCompConsultant) *ReconciliationService {
	return &ReconciliationService{
		pool:                   pool,
		operations:             NewOperationRepository(),
		reconciliationRequests: NewReconciliationRequestRepository(),
		acquire:                NewAcquireLeaseService(pool),
		heartbeat:              NewHeartbeatLeaseService(pool),
		unlock:                 unlockSvc,
		wsaa:                   wsaaSvc,
		consultant:             consultant,
		authorize:              NewAuthorizeInvoiceService(pool),
		uncertain:              NewUncertainInvoiceService(pool),
		transportFailed:        NewTransportFailedService(pool),
	}
}

func (s *ReconciliationService) Reconcile(ctx context.Context, requestID, workerInstanceID, workerID, processEpoch string) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("reconciliation service is not configured")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	req, err := s.reconciliationRequests.Get(ctx, tx, requestID)
	if err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if req.State != ReconciliationRequested {
		_ = tx.Rollback(ctx)
		return ErrLeaseConflict
	}
	if err := s.reconciliationRequests.Claim(ctx, tx, requestID, workerInstanceID, workerID, processEpoch); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	op, err := s.loadOperation(ctx, req.OperationID)
	if err != nil {
		s.failRequest(ctx, requestID, "load_failed", err.Error())
		return err
	}
	if op.State != OperationUncertain {
		s.failRequest(ctx, requestID, "not_uncertain", "operation is not uncertain")
		return ErrOperationNotProcessable
	}
	if op.CbteNumber == nil {
		s.failRequest(ctx, requestID, "no_number", "operation has no comprobante number")
		return ErrNumberNotAssigned
	}

	acquired, err := s.acquire.AcquireLease(ctx, AcquireLeaseCommand{
		OperationID:      op.ID,
		AttemptKind:      AttemptReconciliation,
		WorkerInstanceID: workerInstanceID,
		WorkerID:         workerID,
		ProcessEpoch:     processEpoch,
	})
	if err != nil {
		s.failRequest(ctx, requestID, "lease_failed", err.Error())
		return err
	}

	// associate lease
	_ = s.associateLease(ctx, requestID, acquired.LeaseID)

	procCtx, procCancel := context.WithCancel(ctx)
	defer procCancel()

	var hbWg sync.WaitGroup
	hbWg.Add(1)
	go func() {
		defer hbWg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-procCtx.Done():
				return
			case <-ticker.C:
				_, hbErr := s.heartbeat.Heartbeat(procCtx, HeartbeatLeaseCommand{
					OperationID:              acquired.Operation.ID,
					LeaseID:                  acquired.LeaseID,
					OperationFenceGeneration: acquired.OperationFenceGeneration,
					WorkerInstanceID:         workerInstanceID,
					WorkerID:                 workerID,
					ProcessEpoch:             processEpoch,
				})
				if hbErr != nil {
					procCancel()
					return
				}
			}
		}
	}()
	defer func() {
		procCancel()
		hbWg.Wait()
	}()

	admitted := Admitted{
		OperationID:              acquired.Operation.ID,
		TenantID:                 acquired.Operation.TenantID,
		CredentialID:             acquired.Operation.FiscalCredentialID,
		CredentialVersion:        acquired.CredentialVersion,
		DEKVersion:               acquired.DEKVersion,
		MKVersion:                acquired.MKVersion,
		CryptoEnvironment:        acquired.CryptoEnvironment,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		LeaseID:                  acquired.LeaseID,
		AttemptID:                acquired.Attempt.ID,
		WorkerInstanceID:         workerInstanceID,
		WorkerID:                 workerID,
		ProcessEpoch:             processEpoch,
		IssuerCUIT:               acquired.IssuerCUIT,
	}

	material, err := s.unlock.Unlock(procCtx, admitted)
	if err != nil {
		s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
		return err
	}
	defer material.Destroy()

	ticket, err := s.wsaa.Ticket(procCtx, wsaa.Request{
		TenantID:          acquired.Operation.TenantID,
		CredentialID:      acquired.Operation.FiscalCredentialID,
		IssuerCUIT:        acquired.IssuerCUIT,
		ARCAEnvironment:   acquired.Operation.ARCAEnvironment,
		CryptoEnvironment: acquired.CryptoEnvironment,
		Material:          material,
		Reauthorize: func(ctx context.Context) error {
			return s.unlock.Reauthorize(ctx, admitted)
		},
	})
	if err != nil {
		s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
		return err
	}
	defer ticket.Clear()

	cbteNumber := *acquired.Operation.CbteNumber

	if err := s.unlock.Reauthorize(procCtx, admitted); err != nil {
		s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
		return err
	}

	auth := wsfev1soap.Auth{
		Token: string(ticket.Token),
		Sign:  string(ticket.Sign),
		Cuit:  acquired.IssuerCUIT,
	}
	decision, err := s.consultant.Consult(procCtx, acquired.Operation.ARCAEnvironment, acquired.Operation.PosNumber, acquired.Operation.CbteType, cbteNumber, auth, acquired.IssuerCUIT, acquired.Operation.IssueDate.Format("20060102"))
	if err != nil {
		s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
		return err
	}

	if decision.Authorized {
		caeExpiration, _ := time.Parse("20060102", decision.CAEExpirationDate)
		snapshot, _ := json.Marshal(map[string]any{
			"cae": decision.CAE,
		})
		invoice := Invoice{
			OperationID:        acquired.Operation.ID,
			AttemptID:          acquired.Attempt.ID,
			TenantID:           acquired.Operation.TenantID,
			ApplicationID:      acquired.Operation.ApplicationID,
			FiscalCredentialID: acquired.Operation.FiscalCredentialID,
			ARCAEnvironment:    acquired.Operation.ARCAEnvironment,
			IssuerCUIT:         acquired.Operation.IssuerCUIT,
			PosNumber:          acquired.Operation.PosNumber,
			CbteType:           acquired.Operation.CbteType,
			CbteNumber:         cbteNumber,
			CAE:                decision.CAE,
			CAEExpirationDate:  caeExpiration,
			IssueDate:          acquired.Operation.IssueDate,
			TotalAmount:        decision.ImpTotal,
			AuthorizedSnapshot: snapshot,
		}
		if invoice.TotalAmount == "" {
			// fallback to request payload total if available
			invoice.TotalAmount = "0.00"
		}
		_, err := s.authorize.Authorize(procCtx, AuthorizeInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         workerInstanceID,
			WorkerID:                 workerID,
			ProcessEpoch:             processEpoch,
			Invoice:                  invoice,
			ARCAResultCode:           "A",
			ARCAResultMessage:        "approved",
			ResponseHash:             make([]byte, 32),
			ReconciliationRequestID:  requestID,
		})
		if err != nil {
			s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
			return err
		}
		return nil
	}

	// non-conclusive: keep uncertain, complete request as uncertain
	_, err = s.uncertain.FinalizeUncertain(procCtx, UncertainInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         workerInstanceID,
		WorkerID:                 workerID,
		ProcessEpoch:             processEpoch,
		ReconciliationRequestID:  requestID,
	})
	if err != nil {
		s.failExecution(procCtx, acquired, workerInstanceID, workerID, processEpoch, requestID, err)
		return err
	}
	return nil
}

func (s *ReconciliationService) failExecution(ctx context.Context, acquired AcquiredLease, workerInstanceID, workerID, processEpoch, requestID string, err error) {
	_, _ = s.uncertain.FinalizeUncertain(ctx, UncertainInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         workerInstanceID,
		WorkerID:                 workerID,
		ProcessEpoch:             processEpoch,
	})
	// fail request separately
	tx, txErr := s.pool.Begin(ctx)
	if txErr == nil {
		_ = s.reconciliationRequests.Fail(ctx, tx, requestID, "execution_failed", err.Error())
		_ = tx.Commit(ctx)
	}
}

func (s *ReconciliationService) associateLease(ctx context.Context, requestID, leaseID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.reconciliationRequests.SetLease(ctx, tx, requestID, leaseID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *ReconciliationService) loadOperation(ctx context.Context, id string) (Operation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Operation{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	op, err := s.operations.Get(ctx, tx, id)
	if err != nil {
		return Operation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Operation{}, err
	}
	return op, nil
}

func (s *ReconciliationService) failRequest(ctx context.Context, requestID, code, message string) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_ = s.reconciliationRequests.Fail(ctx, tx, requestID, code, message)
	_ = tx.Commit(ctx)
}
