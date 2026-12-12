package issuance

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

func mapPgError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "23505":
		switch pgErr.ConstraintName {
		case "invoice_operation_idempotency_key":
			return ErrIdempotencyConflict
		case "mk_usage_lease_one_processing_idx", "mk_usage_lease_unresolved_operation_idx":
			return ErrLeaseConflict
		case "issuance_attempt_operation_number_key", "issuance_attempt_operation_id_key":
			return ErrConflict
		case "dek_wrapper_one_active_idx":
			return ErrWrapperUnavailable
		}
		return ErrConflict
	case "23503":
		switch pgErr.ConstraintName {
		case "invoice_operation_credential_fk":
			return ErrInvalidFiscalCredential
		case "invoice_operation_lease_fk", "issuance_attempt_lease_fk":
			return ErrInvalidLease
		}
		// Trigger-raised errors do not carry a constraint name.
		if strings.HasPrefix(pgErr.Message, "lease worker instance does not exist") {
			return ErrInvalidWorker
		}
		if strings.HasPrefix(pgErr.Message, "lease worker MK access does not exist") {
			return ErrWorkerUnauthorized
		}
		if strings.HasPrefix(pgErr.Message, "lease MK does not exist") {
			return ErrMKUnavailable
		}
		return ErrInvalidReference
	case "23514":
		switch pgErr.ConstraintName {
		case "issuance_attempt_finished_check":
			return ErrInvalidTransition
		case "invoice_operation_processing_check", "issuance_attempt_lease_fence_check":
			return ErrInvalidLease
		}
		if strings.HasPrefix(pgErr.Message, "lease worker instance is terminated") ||
			strings.HasPrefix(pgErr.Message, "lease worker instance has termination evidence") {
			return ErrInvalidWorker
		}
		if strings.HasPrefix(pgErr.Message, "lease worker MK access is revoked") {
			return ErrWorkerUnauthorized
		}
		if strings.HasPrefix(pgErr.Message, "lease MK state or fence generation is invalid") {
			return ErrMKUnavailable
		}
		if strings.HasPrefix(pgErr.Message, "invoice issuer does not match the operation") {
			return ErrInvalidReference
		}
		if strings.HasPrefix(pgErr.Message, "invoice requires ") {
			return ErrInvoiceNotAuthorized
		}
		return ErrValidation
	}
	return err
}
