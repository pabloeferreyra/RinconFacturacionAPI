package issuance

import (
	"encoding/json"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
)

type OperationState string

const (
	OperationPending    OperationState = "pending"
	OperationProcessing OperationState = "processing"
	OperationUncertain  OperationState = "uncertain"
	OperationAuthorized OperationState = "authorized"
	OperationRejected   OperationState = "rejected"
)

func (s OperationState) Valid() bool {
	switch s {
	case OperationPending, OperationProcessing, OperationUncertain, OperationAuthorized, OperationRejected:
		return true
	default:
		return false
	}
}

type AttemptStatus string

const (
	AttemptStarted         AttemptStatus = "started"
	AttemptTransportFailed AttemptStatus = "transport_failed"
	AttemptARCARejected    AttemptStatus = "arca_rejected"
	AttemptARCAAuthorized  AttemptStatus = "arca_authorized"
	AttemptUncertain       AttemptStatus = "uncertain"
)

func (s AttemptStatus) Valid() bool {
	switch s {
	case AttemptStarted, AttemptTransportFailed, AttemptARCARejected, AttemptARCAAuthorized, AttemptUncertain:
		return true
	default:
		return false
	}
}

type AttemptKind string

const (
	AttemptIssuance       AttemptKind = "issuance"
	AttemptReconciliation AttemptKind = "reconciliation"
)

func (k AttemptKind) Valid() bool {
	switch k {
	case AttemptIssuance, AttemptReconciliation:
		return true
	default:
		return false
	}
}

type ARCAEnvironment = wsaa.ARCAEnvironment

const (
	ARCAEnvironmentSandbox    = wsaa.ARCAEnvironmentSandbox
	ARCAEnvironmentProduction = wsaa.ARCAEnvironmentProduction
)

type Operation struct {
	ID                        string
	TenantID                  string
	ApplicationID             string
	FiscalCredentialID        string
	ARCAEnvironment           ARCAEnvironment
	IssuerCUIT                string
	IdempotencyKey            string
	RequestHash               []byte
	RequestPayload            json.RawMessage
	CbteType                  int
	PosNumber                 int
	CbteNumber                *int64
	IssueDate                 time.Time
	State                     OperationState
	FenceGeneration           int64
	ProcessingLeaseID         *string
	ProcessingFenceGeneration *int64
	ErrorCode                 *string
	ErrorMessage              *string
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
	StartedProcessingAt       *time.Time
	FinishedAt                *time.Time
}

type Attempt struct {
	ID                       string
	OperationID              string
	AttemptNumber            int
	AttemptKind              AttemptKind
	Status                   AttemptStatus
	StartedAt                time.Time
	FinishedAt               *time.Time
	TransportErrorCode       *string
	TransportErrorMessage    *string
	ARCAResultCode           *string
	ARCAResultMessage        *string
	ResponseHash             []byte
	TimedOut                 bool
	ProcessingLeaseID        *string
	OperationFenceGeneration *int64
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

type ReconciliationRequestState string

const (
	ReconciliationRequested ReconciliationRequestState = "requested"
	ReconciliationClaimed   ReconciliationRequestState = "claimed"
	ReconciliationCompleted ReconciliationRequestState = "completed"
	ReconciliationFailed    ReconciliationRequestState = "failed"
)

func (s ReconciliationRequestState) Valid() bool {
	switch s {
	case ReconciliationRequested, ReconciliationClaimed, ReconciliationCompleted, ReconciliationFailed:
		return true
	default:
		return false
	}
}

type ReconciliationRequest struct {
	ID                        string
	OperationID               string
	RequestedByOperatorID     string
	State                     ReconciliationRequestState
	ClaimedByWorkerInstanceID *string
	ClaimedByWorkerID         *string
	ClaimedByProcessEpoch     *string
	LeaseID                   *string
	Result                    *string
	ErrorCode                 *string
	ErrorMessage              *string
	RequestedAt               time.Time
	StartedAt                 *time.Time
	FinishedAt                *time.Time
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

type Invoice struct {
	ID                 string
	OperationID        string
	AttemptID          string
	TenantID           string
	ApplicationID      string
	FiscalCredentialID string
	ARCAEnvironment    ARCAEnvironment
	IssuerCUIT         string
	PosNumber          int
	CbteType           int
	CbteNumber         int64
	CAE                string
	CAEExpirationDate  time.Time
	IssueDate          time.Time
	TotalAmount        string
	AuthorizedSnapshot json.RawMessage
	CreatedAt          time.Time
}

// Admitted is the immutable identity fixed by the acquired lease. It must be
// kept in memory; mk_usage_lease does not persist the credential version.
type Admitted struct {
	OperationID              string
	TenantID                 string
	CredentialID             string
	CredentialVersion        int64
	DEKVersion               int64
	MKVersion                int64
	CryptoEnvironment        string
	OperationFenceGeneration int64
	LeaseID                  string
	AttemptID                string
	WorkerInstanceID         string
	WorkerID                 string
	ProcessEpoch             string
	IssuerCUIT               string
}

type FECompConsultarDecision struct {
	Authorized        bool
	Uncertain         bool
	NotFound          bool
	Reason            string
	CAE               string
	CAEExpirationDate string
	ImpTotal          string
}
