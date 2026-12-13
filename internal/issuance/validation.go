package issuance

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	uuidPattern        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	cuitPattern        = regexp.MustCompile(`^[0-9]{11}$`)
	totalAmountPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})\.[0-9]{2}$`)
	zeroUUID           = "00000000-0000-0000-0000-000000000000"
)

func ValidateIdempotencyKey(key string) error {
	if key == "" || !utf8.ValidString(key) {
		return ErrValidation
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] == 0x7f {
			return ErrValidation
		}
	}
	return nil
}

func ValidateRequestHash(hash []byte) error {
	if len(hash) != 32 {
		return ErrValidation
	}
	return nil
}

func ValidateRequestPayload(payload json.RawMessage) error {
	if !isJSONObject(payload) {
		return ErrInvalidPayload
	}
	return nil
}

func ValidateARCAEnvironment(environment ARCAEnvironment) error {
	if !environment.Valid() {
		return ErrValidation
	}
	return nil
}

func ValidateOperationState(state OperationState) error {
	if !state.Valid() {
		return ErrValidation
	}
	return nil
}

func ValidateAttemptKind(kind AttemptKind) error {
	if !kind.Valid() {
		return ErrValidation
	}
	return nil
}

func ValidateAttemptStatus(status AttemptStatus) error {
	if !status.Valid() {
		return ErrValidation
	}
	return nil
}

func ValidateOperation(operation Operation) error {
	if !validUUID(operation.ID) ||
		!validUUID(operation.TenantID) ||
		!validUUID(operation.ApplicationID) ||
		!validUUID(operation.FiscalCredentialID) {
		return ErrValidation
	}
	if err := ValidateARCAEnvironment(operation.ARCAEnvironment); err != nil {
		return err
	}
	if err := ValidateIdempotencyKey(operation.IdempotencyKey); err != nil {
		return err
	}
	if err := ValidateRequestHash(operation.RequestHash); err != nil {
		return err
	}
	if err := ValidateRequestPayload(operation.RequestPayload); err != nil {
		return err
	}
	if operation.CbteType <= 0 || operation.PosNumber <= 0 || operation.IssueDate.IsZero() {
		return ErrValidation
	}
	if !cuitPattern.MatchString(operation.IssuerCUIT) {
		return ErrValidation
	}
	if operation.CbteNumber != nil && *operation.CbteNumber <= 0 {
		return ErrValidation
	}
	if err := ValidateOperationState(operation.State); err != nil {
		return err
	}
	if operation.FenceGeneration < 0 {
		return ErrValidation
	}
	if operation.State == OperationProcessing {
		if operation.ProcessingLeaseID == nil || operation.ProcessingFenceGeneration == nil {
			return ErrInvalidLease
		}
		if !validUUID(*operation.ProcessingLeaseID) {
			return ErrInvalidLease
		}
		if *operation.ProcessingFenceGeneration != operation.FenceGeneration {
			return ErrStaleFencing
		}
		return nil
	}
	if operation.ProcessingLeaseID != nil || operation.ProcessingFenceGeneration != nil {
		return ErrInvalidLease
	}
	return nil
}

func ValidateAttempt(attempt Attempt) error {
	if !validUUID(attempt.ID) || !validUUID(attempt.OperationID) {
		return ErrValidation
	}
	if attempt.AttemptNumber <= 0 || attempt.StartedAt.IsZero() {
		return ErrValidation
	}
	if err := ValidateAttemptKind(attempt.AttemptKind); err != nil {
		return err
	}
	if err := ValidateAttemptStatus(attempt.Status); err != nil {
		return err
	}
	if attempt.Status == AttemptStarted {
		if attempt.FinishedAt != nil {
			return ErrInvalidTransition
		}
	} else if attempt.FinishedAt == nil {
		return ErrInvalidTransition
	}
	if attempt.ResponseHash != nil && len(attempt.ResponseHash) != 32 {
		return ErrValidation
	}
	if attempt.ProcessingLeaseID == nil {
		if attempt.OperationFenceGeneration != nil {
			return ErrInvalidLease
		}
		return nil
	}
	if !validUUID(*attempt.ProcessingLeaseID) || attempt.OperationFenceGeneration == nil {
		return ErrInvalidLease
	}
	if *attempt.OperationFenceGeneration <= 0 {
		return ErrStaleFencing
	}
	return nil
}

func ValidateInvoice(invoice Invoice) error {
	if !validUUID(invoice.ID) ||
		!validUUID(invoice.OperationID) ||
		!validUUID(invoice.AttemptID) ||
		!validUUID(invoice.TenantID) ||
		!validUUID(invoice.ApplicationID) ||
		!validUUID(invoice.FiscalCredentialID) {
		return ErrValidation
	}
	if err := ValidateARCAEnvironment(invoice.ARCAEnvironment); err != nil {
		return err
	}
	if !cuitPattern.MatchString(invoice.IssuerCUIT) ||
		invoice.PosNumber <= 0 ||
		invoice.CbteType <= 0 ||
		invoice.CbteNumber <= 0 {
		return ErrValidation
	}
	if strings.TrimSpace(invoice.CAE) == "" ||
		invoice.CAEExpirationDate.IsZero() ||
		invoice.IssueDate.IsZero() {
		return ErrValidation
	}
	if !totalAmountPattern.MatchString(invoice.TotalAmount) {
		return ErrValidation
	}
	if !isJSONObject(invoice.AuthorizedSnapshot) {
		return ErrValidation
	}
	return nil
}

func CanStartIssuance(state OperationState) bool {
	return state == OperationPending
}

func CanStartReconciliation(state OperationState) bool {
	return state == OperationUncertain
}

func CanFinishOperation(state OperationState) bool {
	return state == OperationProcessing
}

func ValidateOperationTransition(from, to OperationState) error {
	if !from.Valid() || !to.Valid() {
		return ErrValidation
	}
	switch from {
	case OperationPending:
		if to == OperationProcessing {
			return nil
		}
	case OperationProcessing:
		if to == OperationUncertain || to == OperationAuthorized || to == OperationRejected || to == OperationPending {
			return nil
		}
	}
	// uncertain -> processing is not a generic transition.
	// ValidateStartProcessing requires AttemptReconciliation for that step.
	return ErrInvalidTransition
}

func ValidateStartProcessing(state OperationState, kind AttemptKind) error {
	if !state.Valid() || !kind.Valid() {
		return ErrValidation
	}
	switch state {
	case OperationPending:
		if kind == AttemptIssuance {
			return nil
		}
		return ErrOperationNotProcessable
	case OperationUncertain:
		if kind == AttemptReconciliation {
			return nil
		}
		return ErrOperationNotProcessable
	case OperationProcessing:
		return ErrOperationNotProcessable
	default:
		return ErrInvalidTransition
	}
}

func ValidateAttemptTransition(current, next AttemptStatus) error {
	if !current.Valid() || !next.Valid() {
		return ErrValidation
	}
	if current != AttemptStarted {
		return ErrAttemptFinished
	}
	if next == AttemptStarted {
		return ErrInvalidTransition
	}
	return nil
}

func OperationStateForAttempt(status AttemptStatus) (OperationState, error) {
	switch status {
	case AttemptARCAAuthorized:
		return OperationAuthorized, nil
	case AttemptARCARejected:
		return OperationRejected, nil
	case AttemptUncertain:
		return OperationUncertain, nil
	case AttemptTransportFailed:
		return "", ErrInvalidTransition
	case AttemptStarted:
		return "", ErrInvalidTransition
	default:
		return "", ErrValidation
	}
}

func ValidateAttemptOutcome(operationState OperationState, status AttemptStatus) error {
	if !operationState.Valid() {
		return ErrValidation
	}
	target, err := OperationStateForAttempt(status)
	if err != nil {
		return err
	}
	if operationState != OperationProcessing {
		return ErrInvalidTransition
	}
	return ValidateOperationTransition(operationState, target)
}

func validUUID(value string) bool {
	return uuidPattern.MatchString(value) && !strings.EqualFold(value, zeroUUID)
}

func isJSONObject(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return false
	}
	return object != nil
}
