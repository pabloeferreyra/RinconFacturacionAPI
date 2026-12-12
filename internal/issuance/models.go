package issuance

import (
	"encoding/json"
	"time"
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

type ARCAEnvironment string

const (
	ARCAEnvironmentSandbox    ARCAEnvironment = "sandbox"
	ARCAEnvironmentProduction ARCAEnvironment = "production"
)

func (e ARCAEnvironment) Valid() bool {
	switch e {
	case ARCAEnvironmentSandbox, ARCAEnvironmentProduction:
		return true
	default:
		return false
	}
}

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
