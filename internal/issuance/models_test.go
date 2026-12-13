package issuance

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

const (
	testOperationID = "11111111-1111-4111-8111-111111111111"
	testTenantID    = "22222222-2222-4222-8222-222222222222"
	testAppID       = "33333333-3333-4333-8333-333333333333"
	testCredential  = "44444444-4444-4444-8444-444444444444"
	testLeaseID     = "55555555-5555-4555-8555-555555555555"
	testAttemptID   = "66666666-6666-4666-8666-666666666666"
	testInvoiceID   = "77777777-7777-4777-8777-777777777777"
)

var testDate = time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC)

func validOperation() Operation {
	return Operation{
		ID:                 testOperationID,
		TenantID:           testTenantID,
		ApplicationID:      testAppID,
		FiscalCredentialID: testCredential,
		ARCAEnvironment:    ARCAEnvironmentSandbox,
		IdempotencyKey:     "request-key",
		RequestHash:        make([]byte, 32),
		RequestPayload:     json.RawMessage(`{"amount": 10.00}`),
		CbteType:           1,
		PosNumber:          1,
		IssuerCUIT:         "20123456789",
		IssueDate:          testDate,
		State:              OperationPending,
		FenceGeneration:    0,
	}
}

func validAttempt() Attempt {
	return Attempt{
		ID:            testAttemptID,
		OperationID:   testOperationID,
		AttemptNumber: 1,
		AttemptKind:   AttemptIssuance,
		Status:        AttemptStarted,
		StartedAt:     testDate,
	}
}

func validInvoice() Invoice {
	return Invoice{
		ID:                 testInvoiceID,
		OperationID:        testOperationID,
		AttemptID:          testAttemptID,
		TenantID:           testTenantID,
		ApplicationID:      testAppID,
		FiscalCredentialID: testCredential,
		ARCAEnvironment:    ARCAEnvironmentSandbox,
		IssuerCUIT:         "20123456789",
		PosNumber:          1,
		CbteType:           1,
		CbteNumber:         1,
		CAE:                "12345678901234",
		CAEExpirationDate:  testDate.AddDate(1, 0, 0),
		IssueDate:          testDate,
		TotalAmount:        "10.00",
		AuthorizedSnapshot: json.RawMessage(`{"cae": "12345678901234"}`),
	}
}

func TestOperationStateValues(t *testing.T) {
	values := []struct {
		state OperationState
		want  string
	}{
		{OperationPending, "pending"},
		{OperationProcessing, "processing"},
		{OperationUncertain, "uncertain"},
		{OperationAuthorized, "authorized"},
		{OperationRejected, "rejected"},
	}
	for _, tt := range values {
		if string(tt.state) != tt.want || !tt.state.Valid() {
			t.Fatalf("state = %q, valid = %v; want %q, true", tt.state, tt.state.Valid(), tt.want)
		}
	}
	if OperationState("unknown").Valid() {
		t.Fatal("unknown operation state is valid")
	}
}

func TestAttemptStatusValues(t *testing.T) {
	values := []struct {
		status AttemptStatus
		want   string
	}{
		{AttemptStarted, "started"},
		{AttemptTransportFailed, "transport_failed"},
		{AttemptARCARejected, "arca_rejected"},
		{AttemptARCAAuthorized, "arca_authorized"},
		{AttemptUncertain, "uncertain"},
	}
	for _, tt := range values {
		if string(tt.status) != tt.want || !tt.status.Valid() {
			t.Fatalf("status = %q, valid = %v; want %q, true", tt.status, tt.status.Valid(), tt.want)
		}
	}
	if AttemptStatus("unknown").Valid() {
		t.Fatal("unknown attempt status is valid")
	}
}

func TestAttemptKindValues(t *testing.T) {
	if string(AttemptIssuance) != "issuance" || !AttemptIssuance.Valid() {
		t.Fatal("invalid issuance attempt kind")
	}
	if string(AttemptReconciliation) != "reconciliation" || !AttemptReconciliation.Valid() {
		t.Fatal("invalid reconciliation attempt kind")
	}
	if AttemptKind("unknown").Valid() {
		t.Fatal("unknown attempt kind is valid")
	}
}

func TestARCAEnvironmentValues(t *testing.T) {
	if string(ARCAEnvironmentSandbox) != "sandbox" || !ARCAEnvironmentSandbox.Valid() {
		t.Fatal("invalid sandbox environment")
	}
	if string(ARCAEnvironmentProduction) != "production" || !ARCAEnvironmentProduction.Valid() {
		t.Fatal("invalid production environment")
	}
	if ARCAEnvironment("homologacion").Valid() {
		t.Fatal("unsupported environment is valid")
	}
}

func TestValidateOperation(t *testing.T) {
	finished := testDate
	lease := testLeaseID
	fence := int64(1)
	zero := zeroUUID

	tests := []struct {
		name   string
		mutate func(*Operation)
		want   error
	}{
		{"valid pending", func(*Operation) {}, nil},
		{"valid processing", func(op *Operation) {
			op.State = OperationProcessing
			op.FenceGeneration = 1
			op.ProcessingLeaseID = &lease
			op.ProcessingFenceGeneration = &fence
		}, nil},
		{"valid terminal", func(op *Operation) {
			op.State = OperationAuthorized
			op.FinishedAt = &finished
		}, nil},
		{"zero id", func(op *Operation) { op.ID = zero }, ErrValidation},
		{"invalid environment", func(op *Operation) { op.ARCAEnvironment = "test" }, ErrValidation},
		{"empty idempotency key", func(op *Operation) { op.IdempotencyKey = "" }, ErrValidation},
		{"short hash", func(op *Operation) { op.RequestHash = make([]byte, 31) }, ErrValidation},
		{"array payload", func(op *Operation) { op.RequestPayload = json.RawMessage(`[]`) }, ErrInvalidPayload},
		{"zero issue date", func(op *Operation) { op.IssueDate = time.Time{} }, ErrValidation},
		{"invalid state", func(op *Operation) { op.State = "unknown" }, ErrValidation},
		{"negative fence", func(op *Operation) { op.FenceGeneration = -1 }, ErrValidation},
		{"processing without lease", func(op *Operation) { op.State = OperationProcessing }, ErrInvalidLease},
		{"processing fence mismatch", func(op *Operation) {
			op.State = OperationProcessing
			op.FenceGeneration = 2
			op.ProcessingLeaseID = &lease
			op.ProcessingFenceGeneration = &fence
		}, ErrStaleFencing},
		{"lease outside processing", func(op *Operation) { op.ProcessingLeaseID = &lease }, ErrInvalidLease},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			operation := validOperation()
			tt.mutate(&operation)
			assertError(t, ValidateOperation(operation), tt.want)
		})
	}
}

func TestValidateAttempt(t *testing.T) {
	finished := testDate

	tests := []struct {
		name   string
		mutate func(*Attempt)
		want   error
	}{
		{"valid started", func(*Attempt) {}, nil},
		{"valid finished", func(attempt *Attempt) {
			attempt.Status = AttemptARCAAuthorized
			attempt.FinishedAt = &finished
		}, nil},
		{"zero operation id", func(attempt *Attempt) { attempt.OperationID = zeroUUID }, ErrValidation},
		{"zero attempt number", func(attempt *Attempt) { attempt.AttemptNumber = 0 }, ErrValidation},
		{"zero started at", func(attempt *Attempt) { attempt.StartedAt = time.Time{} }, ErrValidation},
		{"invalid kind", func(attempt *Attempt) { attempt.AttemptKind = "unknown" }, ErrValidation},
		{"invalid status", func(attempt *Attempt) { attempt.Status = "unknown" }, ErrValidation},
		{"started with finished at", func(attempt *Attempt) { attempt.FinishedAt = &finished }, ErrInvalidTransition},
		{"finished without finished at", func(attempt *Attempt) { attempt.Status = AttemptUncertain }, ErrInvalidTransition},
		{"short response hash", func(attempt *Attempt) { attempt.ResponseHash = make([]byte, 31) }, ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attempt := validAttempt()
			tt.mutate(&attempt)
			assertError(t, ValidateAttempt(attempt), tt.want)
		})
	}
}

func TestValidateInvoice(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Invoice)
		want   error
	}{
		{"valid", func(*Invoice) {}, nil},
		{"zero attempt id", func(invoice *Invoice) { invoice.AttemptID = zeroUUID }, ErrValidation},
		{"invalid environment", func(invoice *Invoice) { invoice.ARCAEnvironment = "test" }, ErrValidation},
		{"invalid cuit", func(invoice *Invoice) { invoice.IssuerCUIT = "123" }, ErrValidation},
		{"zero cbte number", func(invoice *Invoice) { invoice.CbteNumber = 0 }, ErrValidation},
		{"empty cae", func(invoice *Invoice) { invoice.CAE = "  " }, ErrValidation},
		{"zero expiration", func(invoice *Invoice) { invoice.CAEExpirationDate = time.Time{} }, ErrValidation},
		{"invalid total amount", func(invoice *Invoice) { invoice.TotalAmount = "10" }, ErrValidation},
		{"negative total amount", func(invoice *Invoice) { invoice.TotalAmount = "-1.00" }, ErrValidation},
		{"array snapshot", func(invoice *Invoice) { invoice.AuthorizedSnapshot = json.RawMessage(`[]`) }, ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invoice := validInvoice()
			tt.mutate(&invoice)
			assertError(t, ValidateInvoice(invoice), tt.want)
		})
	}
}

func TestValidateInvoiceTotalAmount(t *testing.T) {
	tests := []struct {
		name   string
		amount string
		want   error
	}{
		{"zero", "0.00", nil},
		{"one", "1.00", nil},
		{"maximum", "9999999999999999.99", nil},
		{"over maximum", "10000000000000000.00", ErrValidation},
		{"negative", "-1.00", ErrValidation},
		{"negative maximum", "-9999999999999999.99", ErrValidation},
		{"one decimal", "1.0", ErrValidation},
		{"three decimals", "1.000", ErrValidation},
		{"no decimals", "1", ErrValidation},
		{"comma decimal", "1,00", ErrValidation},
		{"leading space", " 1.00", ErrValidation},
		{"exponent", "1e2.00", ErrValidation},
		{"not a number", "NaN", ErrValidation},
		{"empty", "", ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invoice := validInvoice()
			invoice.TotalAmount = tt.amount
			assertError(t, ValidateInvoice(invoice), tt.want)
		})
	}
}

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("error = %v; want nil", err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v; want %v", err, want)
	}
}
