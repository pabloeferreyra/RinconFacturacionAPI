package issuance

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type AttemptRepository struct{}

func NewAttemptRepository() *AttemptRepository {
	return &AttemptRepository{}
}

const attemptSelect = `SELECT id::text, operation_id::text, attempt_number, attempt_kind,
	status, started_at, finished_at, transport_error_code, transport_error_message,
	arca_result_code, arca_result_message, response_hash, timed_out,
	processing_lease_id::text, operation_fence_generation, created_at, updated_at
	FROM issuance_attempt`

func scanAttempt(row rowScanner) (Attempt, error) {
	var attempt Attempt
	var kind, status string
	err := row.Scan(
		&attempt.ID, &attempt.OperationID, &attempt.AttemptNumber, &kind, &status,
		&attempt.StartedAt, &attempt.FinishedAt, &attempt.TransportErrorCode,
		&attempt.TransportErrorMessage, &attempt.ARCAResultCode,
		&attempt.ARCAResultMessage, &attempt.ResponseHash, &attempt.TimedOut,
		&attempt.ProcessingLeaseID, &attempt.OperationFenceGeneration,
		&attempt.CreatedAt, &attempt.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Attempt{}, ErrAttemptNotFound
	}
	if err != nil {
		return Attempt{}, fmt.Errorf("scan attempt: %w", err)
	}
	attempt.AttemptKind = AttemptKind(kind)
	attempt.Status = AttemptStatus(status)
	return attempt, nil
}

func (r *AttemptRepository) GetByOperationAndID(ctx context.Context, tx pgx.Tx, operationID, id string) (Attempt, error) {
	return scanAttempt(tx.QueryRow(ctx, attemptSelect+" WHERE operation_id = $1::uuid AND id = $2::uuid", operationID, id))
}

// LockByOperationAndID reads the attempt and locks its row. The global lock
// order requires the caller to hold the operation row lock first.
func (r *AttemptRepository) LockByOperationAndID(ctx context.Context, tx pgx.Tx, operationID, id string) (Attempt, error) {
	return scanAttempt(tx.QueryRow(ctx, attemptSelect+" WHERE operation_id = $1::uuid AND id = $2::uuid FOR UPDATE", operationID, id))
}

func (r *AttemptRepository) ListByOperation(ctx context.Context, tx pgx.Tx, operationID string) ([]Attempt, error) {
	rows, err := tx.Query(ctx, attemptSelect+" WHERE operation_id = $1::uuid ORDER BY attempt_number", operationID)
	if err != nil {
		return nil, fmt.Errorf("list attempts: %w", err)
	}
	defer rows.Close()
	result := make([]Attempt, 0)
	for rows.Next() {
		attempt, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attempts: %w", err)
	}
	return result, nil
}

// NextNumber returns the next attempt number for an operation. The caller must
// hold the operation row lock for the whole transaction.
func (r *AttemptRepository) NextNumber(ctx context.Context, tx pgx.Tx, operationID string) (int, error) {
	var number int
	err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(attempt_number), 0) + 1
		FROM issuance_attempt WHERE operation_id = $1::uuid`, operationID).Scan(&number)
	if err != nil {
		return 0, fmt.Errorf("next attempt number: %w", err)
	}
	return number, nil
}

func (r *AttemptRepository) Create(ctx context.Context, tx pgx.Tx, attempt Attempt) error {
	_, err := tx.Exec(ctx, `INSERT INTO issuance_attempt
		(id, operation_id, attempt_number, attempt_kind, status, started_at,
		 finished_at, transport_error_code, transport_error_message, arca_result_code,
		 arca_result_message, response_hash, timed_out, processing_lease_id,
		 operation_fence_generation)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
			$14::uuid, $15)`,
		attempt.ID, attempt.OperationID, attempt.AttemptNumber, string(attempt.AttemptKind),
		string(attempt.Status), attempt.StartedAt, attempt.FinishedAt,
		attempt.TransportErrorCode, attempt.TransportErrorMessage, attempt.ARCAResultCode,
		attempt.ARCAResultMessage, attempt.ResponseHash, attempt.TimedOut,
		attempt.ProcessingLeaseID, attempt.OperationFenceGeneration,
	)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}

// MarkUncertain finishes the started attempt that holds the recovered lease.
// The provenance columns are kept. Exactly one started attempt can match,
// because issuance_attempt_one_active_idx allows one started attempt per
// operation and the provenance is part of the condition.
func (r *AttemptRepository) MarkUncertain(ctx context.Context, tx pgx.Tx, operationID, leaseID string, fence int64) (Attempt, error) {
	attempt, err := scanAttempt(tx.QueryRow(ctx, `UPDATE issuance_attempt
		SET status = 'uncertain', finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE operation_id = $1::uuid AND processing_lease_id = $2::uuid
		  AND operation_fence_generation = $3 AND status = 'started'
		RETURNING id::text, operation_id::text, attempt_number, attempt_kind,
		  status, started_at, finished_at, transport_error_code, transport_error_message,
		  arca_result_code, arca_result_message, response_hash, timed_out,
		  processing_lease_id::text, operation_fence_generation, created_at, updated_at`,
		operationID, leaseID, fence))
	if errors.Is(err, ErrAttemptNotFound) {
		return Attempt{}, ErrLeaseNotRecoverable
	}
	if err != nil {
		return Attempt{}, err
	}
	return attempt, nil
}

// UpdateResult persists a worker result. The global lock order is operation,
// lease, attempt: the operation row lock serializes it with FinishFenced and
// with the authorization transaction, so a result that arrives after the
// operation was authorized or rejected is rejected as late.
func (r *AttemptRepository) UpdateResult(ctx context.Context, tx pgx.Tx, attempt Attempt) error {
	if attempt.Status == AttemptStarted || !attempt.Status.Valid() {
		return ErrInvalidTransition
	}
	if attempt.FinishedAt == nil {
		return ErrInvalidTransition
	}
	if attempt.ProcessingLeaseID == nil || attempt.OperationFenceGeneration == nil {
		return ErrInvalidLease
	}

	var operationState string
	var operationFence int64
	var processingLease *string
	var processingFence *int64
	err := tx.QueryRow(ctx, `SELECT state, fence_generation,
		processing_lease_id::text, processing_fence_generation
		FROM invoice_operation WHERE id = $1::uuid FOR UPDATE`,
		attempt.OperationID).Scan(&operationState, &operationFence, &processingLease, &processingFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAttemptNotFound
	}
	if err != nil {
		return fmt.Errorf("lock operation for result: %w", err)
	}
	if operationState != string(OperationProcessing) {
		// The operation already finished, so this worker lost authority.
		return ErrAttemptFinished
	}
	if processingLease == nil || *processingLease != *attempt.ProcessingLeaseID ||
		processingFence == nil || *processingFence != *attempt.OperationFenceGeneration ||
		operationFence != *attempt.OperationFenceGeneration {
		return ErrInvalidLease
	}

	var leaseState string
	var leaseFence int64
	var heartbeatFresh bool
	err = tx.QueryRow(ctx, `SELECT state, operation_fence_generation,
		heartbeat_at >= clock_timestamp() - interval '30 seconds'
		FROM mk_usage_lease
		WHERE id = $1::uuid AND operation_id = $2::uuid
		FOR UPDATE`, *attempt.ProcessingLeaseID, attempt.OperationID).Scan(
		&leaseState, &leaseFence, &heartbeatFresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidLease
	}
	if err != nil {
		return fmt.Errorf("lock lease for result: %w", err)
	}
	if leaseState != "open" || !heartbeatFresh ||
		leaseFence != *attempt.OperationFenceGeneration {
		return ErrInvalidLease
	}

	stored, err := r.LockByOperationAndID(ctx, tx, attempt.OperationID, attempt.ID)
	if err != nil {
		return err
	}
	if stored.Status != AttemptStarted {
		return ErrAttemptFinished
	}
	if stored.ProcessingLeaseID == nil || *stored.ProcessingLeaseID != *attempt.ProcessingLeaseID ||
		stored.OperationFenceGeneration == nil || *stored.OperationFenceGeneration != *attempt.OperationFenceGeneration {
		return ErrInvalidLease
	}

	tag, err := tx.Exec(ctx, `UPDATE issuance_attempt
		SET status = $3, finished_at = $4, transport_error_code = $5,
			transport_error_message = $6, arca_result_code = $7,
			arca_result_message = $8, response_hash = $9, timed_out = $10,
			updated_at = now()
		WHERE operation_id = $1::uuid AND id = $2::uuid AND status = 'started'
		  AND processing_lease_id = $11::uuid AND operation_fence_generation = $12`,
		attempt.OperationID, attempt.ID, string(attempt.Status), attempt.FinishedAt,
		attempt.TransportErrorCode, attempt.TransportErrorMessage, attempt.ARCAResultCode,
		attempt.ARCAResultMessage, attempt.ResponseHash, attempt.TimedOut,
		*attempt.ProcessingLeaseID, *attempt.OperationFenceGeneration,
	)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrAttemptFinished
	}
	return nil
}
