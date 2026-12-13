package issuance

import (
	"encoding/json"
	"testing"
)

func TestValidateIdempotencyKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want error
	}{
		{"empty", "", ErrValidation},
		{"newline", "key\nvalue", ErrValidation},
		{"nul", "key\x00value", ErrValidation},
		{"delete", "key\x7fvalue", ErrValidation},
		{"invalid utf8", string([]byte{0xff}), ErrValidation},
		{"normal", "request-key", nil},
		{"unicode", "clé", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateIdempotencyKey(tt.key), tt.want)
		})
	}
}

func TestValidateRequestHash(t *testing.T) {
	tests := []struct {
		name string
		size int
		want error
	}{
		{"nil", 0, ErrValidation},
		{"31 bytes", 31, ErrValidation},
		{"32 bytes", 32, nil},
		{"33 bytes", 33, ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateRequestHash(make([]byte, tt.size)), tt.want)
		})
	}
}

func TestValidateRequestPayload(t *testing.T) {
	tests := []struct {
		name    string
		payload json.RawMessage
		want    error
	}{
		{"nil", nil, ErrInvalidPayload},
		{"empty", json.RawMessage(``), ErrInvalidPayload},
		{"invalid", json.RawMessage(`{"amount":`), ErrInvalidPayload},
		{"array", json.RawMessage(`[]`), ErrInvalidPayload},
		{"scalar", json.RawMessage(`1`), ErrInvalidPayload},
		{"string", json.RawMessage(`"text"`), ErrInvalidPayload},
		{"null", json.RawMessage(`null`), ErrInvalidPayload},
		{"object", json.RawMessage(`{"amount": 10.00}`), nil},
		{"empty object", json.RawMessage(`{}`), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateRequestPayload(tt.payload), tt.want)
		})
	}
}

func TestValidateStartProcessing(t *testing.T) {
	tests := []struct {
		name  string
		state OperationState
		kind  AttemptKind
		want  error
	}{
		{"pending issuance", OperationPending, AttemptIssuance, nil},
		{"pending reconciliation", OperationPending, AttemptReconciliation, ErrOperationNotProcessable},
		{"uncertain issuance", OperationUncertain, AttemptIssuance, ErrOperationNotProcessable},
		{"uncertain reconciliation", OperationUncertain, AttemptReconciliation, nil},
		{"processing issuance", OperationProcessing, AttemptIssuance, ErrOperationNotProcessable},
		{"processing reconciliation", OperationProcessing, AttemptReconciliation, ErrOperationNotProcessable},
		{"authorized issuance", OperationAuthorized, AttemptIssuance, ErrInvalidTransition},
		{"authorized reconciliation", OperationAuthorized, AttemptReconciliation, ErrInvalidTransition},
		{"rejected issuance", OperationRejected, AttemptIssuance, ErrInvalidTransition},
		{"invalid state", OperationState("unknown"), AttemptIssuance, ErrValidation},
		{"invalid kind", OperationPending, AttemptKind("unknown"), ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateStartProcessing(tt.state, tt.kind), tt.want)
		})
	}
}

func TestNormalIssuanceRejectedFromUncertain(t *testing.T) {
	if CanStartIssuance(OperationUncertain) {
		t.Fatal("normal issuance is enabled from uncertain")
	}
	assertError(t, ValidateStartProcessing(OperationUncertain, AttemptIssuance), ErrOperationNotProcessable)
	assertError(t, ValidateOperationTransition(OperationUncertain, OperationProcessing), ErrInvalidTransition)
	assertError(t, ValidateAttemptOutcome(OperationUncertain, AttemptARCAAuthorized), ErrInvalidTransition)
	assertError(t, ValidateStartProcessing(OperationUncertain, AttemptReconciliation), nil)
}

func TestValidateOperationTransition(t *testing.T) {
	tests := []struct {
		name string
		from OperationState
		to   OperationState
		want error
	}{
		{"pending to processing", OperationPending, OperationProcessing, nil},
		{"pending to authorized", OperationPending, OperationAuthorized, ErrInvalidTransition},
		{"processing to uncertain", OperationProcessing, OperationUncertain, nil},
		{"processing to authorized", OperationProcessing, OperationAuthorized, nil},
		{"processing to rejected", OperationProcessing, OperationRejected, nil},
		{"processing to pending", OperationProcessing, OperationPending, nil},
		{"uncertain to processing is not generic", OperationUncertain, OperationProcessing, ErrInvalidTransition},
		{"uncertain to authorized", OperationUncertain, OperationAuthorized, ErrInvalidTransition},
		{"authorized to processing", OperationAuthorized, OperationProcessing, ErrInvalidTransition},
		{"rejected to processing", OperationRejected, OperationProcessing, ErrInvalidTransition},
		{"invalid state", OperationState("unknown"), OperationProcessing, ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateOperationTransition(tt.from, tt.to), tt.want)
		})
	}
}

func TestValidateAttemptTransition(t *testing.T) {
	tests := []struct {
		name    string
		current AttemptStatus
		next    AttemptStatus
		want    error
	}{
		{"started to authorized", AttemptStarted, AttemptARCAAuthorized, nil},
		{"started to rejected", AttemptStarted, AttemptARCARejected, nil},
		{"started to transport failed", AttemptStarted, AttemptTransportFailed, nil},
		{"started to uncertain", AttemptStarted, AttemptUncertain, nil},
		{"started to started", AttemptStarted, AttemptStarted, ErrInvalidTransition},
		{"authorized to uncertain", AttemptARCAAuthorized, AttemptUncertain, ErrAttemptFinished},
		{"rejected to authorized", AttemptARCARejected, AttemptARCAAuthorized, ErrAttemptFinished},
		{"invalid status", AttemptStarted, AttemptStatus("unknown"), ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateAttemptTransition(tt.current, tt.next), tt.want)
		})
	}
}

func TestOperationStateForAttempt(t *testing.T) {
	tests := []struct {
		name   string
		status AttemptStatus
		want   OperationState
		err    error
	}{
		{"authorized", AttemptARCAAuthorized, OperationAuthorized, nil},
		{"rejected", AttemptARCARejected, OperationRejected, nil},
		{"transport failed", AttemptTransportFailed, "", ErrInvalidTransition},
		{"uncertain", AttemptUncertain, OperationUncertain, nil},
		{"started", AttemptStarted, "", ErrInvalidTransition},
		{"invalid", AttemptStatus("unknown"), "", ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := OperationStateForAttempt(tt.status)
			if got != tt.want {
				t.Fatalf("state = %q; want %q", got, tt.want)
			}
			assertError(t, err, tt.err)
		})
	}
}

func TestValidateAttemptOutcome(t *testing.T) {
	tests := []struct {
		name   string
		state  OperationState
		status AttemptStatus
		want   error
	}{
		{"authorized", OperationProcessing, AttemptARCAAuthorized, nil},
		{"rejected", OperationProcessing, AttemptARCARejected, nil},
		{"transport failed", OperationProcessing, AttemptTransportFailed, ErrInvalidTransition},
		{"uncertain", OperationProcessing, AttemptUncertain, nil},
		{"started", OperationProcessing, AttemptStarted, ErrInvalidTransition},
		{"operation not processing", OperationUncertain, AttemptARCAAuthorized, ErrInvalidTransition},
		{"terminal operation", OperationAuthorized, AttemptUncertain, ErrInvalidTransition},
		{"invalid operation state", OperationState("unknown"), AttemptUncertain, ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, ValidateAttemptOutcome(tt.state, tt.status), tt.want)
		})
	}
}
