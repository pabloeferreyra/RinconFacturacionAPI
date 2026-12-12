package issuance

import "errors"

var (
	ErrOperationNotFound       = errors.New("issuance operation not found")
	ErrAttemptNotFound         = errors.New("issuance attempt not found")
	ErrInvoiceNotFound         = errors.New("issuance invoice not found")
	ErrIdempotencyConflict     = errors.New("idempotency key conflict")
	ErrConflict                = errors.New("issuance resource conflict")
	ErrInvalidReference        = errors.New("invalid issuance reference")
	ErrInvalidTransition       = errors.New("invalid state transition")
	ErrOperationNotProcessable = errors.New("operation is not processable")
	ErrAttemptFinished         = errors.New("attempt already finished")
	ErrStaleFencing            = errors.New("stale fencing generation")
	ErrInvalidLease            = errors.New("invalid processing lease")
	ErrInvalidFiscalCredential = errors.New("invalid or inactive fiscal credential")
	ErrInvoiceNotAuthorized    = errors.New("invoice is not authorized")
	ErrInvalidWorker           = errors.New("invalid or terminated worker instance")
	ErrWorkerUnauthorized      = errors.New("worker is not authorized for the MK")
	ErrMKUnavailable           = errors.New("no active MK is available")
	ErrWrapperUnavailable      = errors.New("no active DEK wrapper is available")
	ErrLeaseConflict           = errors.New("processing lease conflict")
	ErrLeaseExpired            = errors.New("processing lease has expired")
	ErrLeaseNotRecoverable     = errors.New("processing lease is not recoverable")
	ErrAuditEvent              = errors.New("cannot record MK audit event")
	ErrInvalidPayload          = errors.New("invalid JSON payload")
	ErrValidation              = errors.New("invalid issuance data")

	ErrNumberSequenceNotInitialized = errors.New("invoice number sequence is not initialized")
	ErrNumberSequenceBlocked        = errors.New("invoice number sequence is blocked by an unresolved operation")
	ErrNumberNotAssigned            = errors.New("invoice operation has no comprobante number")
)
