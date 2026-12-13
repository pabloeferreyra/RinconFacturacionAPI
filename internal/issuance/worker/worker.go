package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1"
	wsfev1soap "github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

// Dependencies holds the services required by the worker runner.
type Dependencies struct {
	Pool                   *pgxpool.Pool
	Operations             *issuance.OperationRepository
	Leases                 *issuance.LeaseRepository
	Acquire                *issuance.AcquireLeaseService
	Heartbeat              *issuance.HeartbeatLeaseService
	Recovery               *issuance.RecoverLeaseService
	Unlock                 *unlock.Service
	WSAA                   *wsaa.Service
	SOAP                   *wsfev1soap.Client
	Authorize              *issuance.AuthorizeInvoiceService
	Reject                 *issuance.RejectInvoiceService
	Uncertain              *issuance.UncertainInvoiceService
	TransportFailed        *issuance.TransportFailedService
	Reconciliation         *issuance.ReconciliationService
	ReconciliationRequests *issuance.ReconciliationRequestRepository
}

// Config configures the worker runner.
type Config struct {
	Workers           int
	PollInterval      time.Duration
	HeartbeatInterval time.Duration
	RecoveryInterval  time.Duration
	LeaseExpiry       time.Duration
	BatchSize         int
	WorkerID          string
	WorkerInstanceID  string
	ProcessEpoch      string
}

// Runner runs a configurable number of workers over pending operations.
type Runner struct {
	cfg  Config
	deps Dependencies

	workerInstanceID string
	workerID         string
	processEpoch     string

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewRunner creates a runner and validates its configuration and dependencies.
func NewRunner(cfg Config, deps Dependencies) (*Runner, error) {
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 1 * time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 10 * time.Second
	}
	if cfg.RecoveryInterval <= 0 {
		cfg.RecoveryInterval = 5 * time.Second
	}
	if cfg.LeaseExpiry <= 0 {
		cfg.LeaseExpiry = 30 * time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 10
	}
	if cfg.HeartbeatInterval >= cfg.LeaseExpiry {
		return nil, fmt.Errorf("heartbeat interval must be smaller than lease expiry")
	}
	if deps.Pool == nil || deps.Operations == nil || deps.Leases == nil || deps.Acquire == nil ||
		deps.Heartbeat == nil || deps.Recovery == nil || deps.Unlock == nil ||
		deps.WSAA == nil || deps.SOAP == nil || deps.Authorize == nil ||
		deps.Reject == nil || deps.Uncertain == nil || deps.TransportFailed == nil ||
		deps.Reconciliation == nil || deps.ReconciliationRequests == nil {
		return nil, fmt.Errorf("worker dependencies are incomplete")
	}
	if cfg.WorkerID == "" {
		cfg.WorkerID = "worker"
	}
	instanceID := cfg.WorkerInstanceID
	if instanceID == "" {
		id, err := newUUID()
		if err != nil {
			return nil, fmt.Errorf("generate worker instance id: %w", err)
		}
		instanceID = id
	}
	epoch := cfg.ProcessEpoch
	if epoch == "" {
		id, err := newUUID()
		if err != nil {
			return nil, fmt.Errorf("generate process epoch: %w", err)
		}
		epoch = id
	}
	return &Runner{
		cfg:              cfg,
		deps:             deps,
		workerInstanceID: instanceID,
		workerID:         cfg.WorkerID,
		processEpoch:     epoch,
	}, nil
}

// Start begins the workers. It returns immediately; call Stop for shutdown.
func (r *Runner) Start(ctx context.Context) context.Context {
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	for i := 0; i < r.cfg.Workers; i++ {
		r.wg.Add(1)
		go func(id int) {
			defer r.wg.Done()
			r.workerLoop(runCtx, id)
		}(i)
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.recoveryLoop(runCtx)
	}()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.reconciliationLoop(runCtx)
	}()
	return runCtx
}

// WorkerInstanceID returns the worker instance identifier used by this runner.
func (r *Runner) WorkerInstanceID() string { return r.workerInstanceID }

// ProcessEpoch returns the process epoch used by this runner.
func (r *Runner) ProcessEpoch() string { return r.processEpoch }

// Stop cancels all workers and waits for completion.
func (r *Runner) Stop() {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
}

func (r *Runner) workerLoop(ctx context.Context, id int) {
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ops, err := r.deps.Operations.ListPending(ctx, r.deps.Pool, r.cfg.BatchSize)
			if err != nil {
				continue
			}
			for _, op := range ops {
				if ctx.Err() != nil {
					return
				}
				_ = r.ProcessOperation(ctx, op.ID)
			}
		}
		_ = id
	}
}

func (r *Runner) recoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.RecoveryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runRecovery(ctx)
		}
	}
}

func (r *Runner) runRecovery(ctx context.Context) {
	cursor := (*issuance.ExpiredLeaseCursor)(nil)
	for {
		if ctx.Err() != nil {
			return
		}
		page, err := r.deps.Leases.ListExpired(ctx, r.deps.Pool, issuance.ExpiredLeaseRequest{
			Limit:  100,
			Cursor: cursor,
		})
		if err != nil {
			return
		}
		for _, expired := range page {
			_, _ = r.deps.Recovery.RecoverLease(ctx, issuance.RecoverLeaseCommand{
				OperationID:              expired.OperationID,
				LeaseID:                  expired.ID,
				OperationFenceGeneration: expired.OperationFenceGeneration,
				WorkerInstanceID:         expired.WorkerInstanceID,
				WorkerID:                 expired.WorkerID,
				ProcessEpoch:             expired.ProcessEpoch,
			})
		}
		if len(page) == 0 {
			return
		}
		last := page[len(page)-1]
		cursor = &issuance.ExpiredLeaseCursor{
			HeartbeatAt: last.HeartbeatAt,
			LeaseID:     last.ID,
		}
		// One page per cycle to avoid long runs; exit after first page.
		return
	}
}

// ProcessOperation runs the full emission circuit for one operation.
func (r *Runner) reconciliationLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			requests, err := r.deps.ReconciliationRequests.ListRequested(ctx, r.deps.Pool, r.cfg.BatchSize)
			if err != nil {
				continue
			}
			for _, req := range requests {
				if ctx.Err() != nil {
					return
				}
				if err := r.deps.Reconciliation.Reconcile(ctx, req.ID, r.workerInstanceID, r.workerID, r.processEpoch); err != nil {
					slog.WarnContext(ctx, "reconciliation failed", "reconciliation_request_id", req.ID, "worker_instance_id", r.workerInstanceID, "error", err.Error())
				}
			}
		}
	}
}

func (r *Runner) ProcessOperation(ctx context.Context, operationID string) error {
	startedAt := time.Now()
	outcome := "unknown"
	defer func() {
		slog.InfoContext(ctx, "worker operation finished", "operation_id", operationID, "worker_instance_id", r.workerInstanceID, "process_epoch", r.processEpoch, "duration_ms", time.Since(startedAt).Milliseconds(), "outcome", outcome)
	}()
	slog.InfoContext(ctx, "worker operation started", "operation_id", operationID, "worker_instance_id", r.workerInstanceID, "process_epoch", r.processEpoch)
	op, err := r.loadOperation(ctx, operationID)
	if err != nil {
		outcome = "load_failed"
		return err
	}
	if op.State != issuance.OperationPending {
		outcome = "skipped"
		return nil
	}

	acquired, err := r.deps.Acquire.AcquireLease(ctx, issuance.AcquireLeaseCommand{
		OperationID:      op.ID,
		AttemptKind:      issuance.AttemptIssuance,
		WorkerInstanceID: r.workerInstanceID,
		WorkerID:         r.workerID,
		ProcessEpoch:     r.processEpoch,
	})
	if err != nil {
		outcome = "lease_failed"
		// Contention or ineligibility: do not stop the worker.
		return err
	}

	procCtx, procCancel := context.WithCancel(ctx)
	defer procCancel()

	var hbWg sync.WaitGroup
	hbWg.Add(1)
	go func() {
		defer hbWg.Done()
		ticker := time.NewTicker(r.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-procCtx.Done():
				return
			case <-ticker.C:
				_, hbErr := r.deps.Heartbeat.Heartbeat(procCtx, issuance.HeartbeatLeaseCommand{
					OperationID:              acquired.Operation.ID,
					LeaseID:                  acquired.LeaseID,
					OperationFenceGeneration: acquired.OperationFenceGeneration,
					WorkerInstanceID:         r.workerInstanceID,
					WorkerID:                 r.workerID,
					ProcessEpoch:             r.processEpoch,
				})
				if hbErr != nil {
					slog.WarnContext(procCtx, "heartbeat failed", "operation_id", acquired.Operation.ID, "lease_id", acquired.LeaseID, "worker_instance_id", r.workerInstanceID, "error", hbErr.Error())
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

	admitted := unlock.Admitted{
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
		WorkerInstanceID:         r.workerInstanceID,
		WorkerID:                 r.workerID,
		ProcessEpoch:             r.processEpoch,
		IssuerCUIT:               acquired.IssuerCUIT,
	}

	material, err := r.deps.Unlock.Unlock(procCtx, admitted)
	if err != nil {
		outcome = "transport_failed"
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}
	defer material.Destroy()

	wsaaStart := time.Now()
	ticket, err := r.deps.WSAA.Ticket(procCtx, wsaa.Request{
		TenantID:          acquired.Operation.TenantID,
		CredentialID:      acquired.Operation.FiscalCredentialID,
		IssuerCUIT:        acquired.IssuerCUIT,
		ARCAEnvironment:   acquired.Operation.ARCAEnvironment,
		CryptoEnvironment: acquired.CryptoEnvironment,
		Material:          material,
		Reauthorize: func(ctx context.Context) error {
			return r.deps.Unlock.Reauthorize(ctx, admitted)
		},
	})
	wsaaDuration := time.Since(wsaaStart).Milliseconds()
	if err != nil {
		outcome = "transport_failed"
		slog.WarnContext(procCtx, "external call failed", "service", "wsaa", "operation", "Ticket", "arca_environment", string(acquired.Operation.ARCAEnvironment), "duration_ms", wsaaDuration, "classification", "pre_transmission", "error", err.Error())
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}
	slog.InfoContext(procCtx, "external call completed", "service", "wsaa", "operation", "Ticket", "arca_environment", string(acquired.Operation.ARCAEnvironment), "duration_ms", wsaaDuration, "result", "ok")
	defer ticket.Clear()

	// Build request.
	cbteNumber := int64(0)
	if acquired.Operation.CbteNumber != nil {
		cbteNumber = *acquired.Operation.CbteNumber
	}
	if cbteNumber <= 0 {
		err := fmt.Errorf("operation has no comprobante number")
		outcome = "transport_failed"
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}

	var detail wsfev1.FECAEDetRequest
	if len(acquired.Operation.RequestPayload) > 0 {
		_ = json.Unmarshal(acquired.Operation.RequestPayload, &detail)
	}
	detail.CbteDesde = cbteNumber
	detail.CbteHasta = cbteNumber
	if detail.CbteFch == "" {
		detail.CbteFch = acquired.Operation.IssueDate.Format("20060102")
	}

	req := wsfev1.FECAESolicitarRequest{
		FeCAEReq: wsfev1.FeCAEReq{
			FeCabReq: wsfev1.FeCabReq{
				CantReg:  1,
				PtoVta:   acquired.Operation.PosNumber,
				CbteTipo: acquired.Operation.CbteType,
			},
			FeDetReq: []wsfev1.FECAEDetRequest{detail},
		},
	}

	if verrs := wsfev1.ValidateFECAESolicitarRequest(req); len(verrs) > 0 {
		err := fmt.Errorf("validation: %w", verrs)
		outcome = "transport_failed"
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}

	params, err := wsfev1.BuildFECAESolicitarRequest(req)
	if err != nil {
		outcome = "transport_failed"
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}

	// crypto guard before transmission
	if err := r.deps.Unlock.Reauthorize(procCtx, admitted); err != nil {
		outcome = "transport_failed"
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}

	auth := wsfev1soap.Auth{
		Token: string(ticket.Token),
		Sign:  string(ticket.Sign),
		Cuit:  acquired.IssuerCUIT,
	}
	soapStart := time.Now()
	responseBytes, err := r.deps.SOAP.Call(procCtx, acquired.Operation.ARCAEnvironment, "FECAESolicitar", params, auth)
	soapDuration := time.Since(soapStart).Milliseconds()
	if err != nil {
		if errors.Is(err, wsfev1soap.ErrOutcomeUnknown) {
			outcome = "uncertain"
			slog.WarnContext(procCtx, "external call failed", "service", "wsfev1", "operation", "FECAESolicitar", "arca_environment", string(acquired.Operation.ARCAEnvironment), "duration_ms", soapDuration, "classification", "post_transmission_uncertain", "error", err.Error())
			r.finalizeUncertain(procCtx, acquired)
			return err
		}
		outcome = "transport_failed"
		slog.WarnContext(procCtx, "external call failed", "service", "wsfev1", "operation", "FECAESolicitar", "arca_environment", string(acquired.Operation.ARCAEnvironment), "duration_ms", soapDuration, "classification", "pre_transmission_or_transport", "error", err.Error())
		r.finalizeTransportFailed(procCtx, acquired, err)
		return err
	}
	slog.InfoContext(procCtx, "external call completed", "service", "wsfev1", "operation", "FECAESolicitar", "arca_environment", string(acquired.Operation.ARCAEnvironment), "duration_ms", soapDuration, "result", "response_received")

	response, err := wsfev1.ParseFECAESolicitarResponse(responseBytes)
	if err != nil {
		outcome = "uncertain"
		// Parse failure after a response was received: conservative uncertain.
		r.finalizeUncertain(procCtx, acquired)
		return err
	}

	decision := wsfev1.InterpretFECAESolicitarResponse(response, wsfev1.FECAESolicitarExpected{
		IssuerCUIT: acquired.IssuerCUIT,
		PosNumber:  acquired.Operation.PosNumber,
		CbteType:   acquired.Operation.CbteType,
		CbteNumber: cbteNumber,
		CantReg:    1,
	})

	switch decision.Outcome {
	case wsfev1.FECAESolicitarOutcomeAuthorized:
		outcome = "authorized"
		caeExpiration, _ := time.Parse("20060102", decision.CAEExpirationDate)
		snapshot, _ := json.Marshal(map[string]any{
			"cae":          decision.CAE,
			"observations": decision.Observations,
		})
		invoice := issuance.Invoice{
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
			TotalAmount:        detail.ImpTotal,
			AuthorizedSnapshot: snapshot,
		}
		_, err := r.deps.Authorize.Authorize(procCtx, issuance.AuthorizeInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         r.workerInstanceID,
			WorkerID:                 r.workerID,
			ProcessEpoch:             r.processEpoch,
			Invoice:                  invoice,
			ARCAResultCode:           "A",
			ARCAResultMessage:        "approved",
			ResponseHash:             make([]byte, 32),
		})
		if err != nil {
			outcome = "uncertain"
			// Persistence failure after authorization: do not resend; mark uncertain.
			r.finalizeUncertain(procCtx, acquired)
			return err
		}
	case wsfev1.FECAESolicitarOutcomeRejected:
		outcome = "rejected"
		var code, msg string
		if len(decision.Errors) > 0 {
			code = fmt.Sprintf("%d", decision.Errors[0].Code)
			msg = decision.Errors[0].Msg
		}
		_, err := r.deps.Reject.Reject(procCtx, issuance.RejectInvoiceCommand{
			OperationID:              acquired.Operation.ID,
			AttemptID:                acquired.Attempt.ID,
			LeaseID:                  acquired.LeaseID,
			OperationFenceGeneration: acquired.OperationFenceGeneration,
			WorkerInstanceID:         r.workerInstanceID,
			WorkerID:                 r.workerID,
			ProcessEpoch:             r.processEpoch,
			ARCAResultCode:           code,
			ARCAResultMessage:        msg,
			ResponseHash:             make([]byte, 32),
		})
		if err != nil {
			outcome = "uncertain"
			r.finalizeUncertain(procCtx, acquired)
			return err
		}
	case wsfev1.FECAESolicitarOutcomeUncertain:
		outcome = "uncertain"
		r.finalizeUncertain(procCtx, acquired)
	default:
		outcome = "uncertain"
		r.finalizeUncertain(procCtx, acquired)
	}

	return nil
}

func (r *Runner) finalizeTransportFailed(ctx context.Context, acquired issuance.AcquiredLease, err error) {
	_, _ = r.deps.TransportFailed.FinalizeTransportFailed(ctx, issuance.TransportFailedCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         r.workerInstanceID,
		WorkerID:                 r.workerID,
		ProcessEpoch:             r.processEpoch,
		ErrorCode:                errCode(err),
		ErrorMessage:             err.Error(),
	})
}

func (r *Runner) finalizeUncertain(ctx context.Context, acquired issuance.AcquiredLease) {
	_, _ = r.deps.Uncertain.FinalizeUncertain(ctx, issuance.UncertainInvoiceCommand{
		OperationID:              acquired.Operation.ID,
		AttemptID:                acquired.Attempt.ID,
		LeaseID:                  acquired.LeaseID,
		OperationFenceGeneration: acquired.OperationFenceGeneration,
		WorkerInstanceID:         r.workerInstanceID,
		WorkerID:                 r.workerID,
		ProcessEpoch:             r.processEpoch,
	})
}

func (r *Runner) loadOperation(ctx context.Context, id string) (issuance.Operation, error) {
	tx, err := r.deps.Pool.Begin(ctx)
	if err != nil {
		return issuance.Operation{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	op, err := r.deps.Operations.Get(ctx, tx, id)
	if err != nil {
		return issuance.Operation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return issuance.Operation{}, err
	}
	return op, nil
}

func errCode(err error) string {
	if err == nil {
		return ""
	}
	return "transport_failed"
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := make([]byte, 32)
	hex.Encode(encoded, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}
