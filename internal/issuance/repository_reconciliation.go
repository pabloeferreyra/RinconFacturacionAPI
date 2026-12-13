package issuance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type ReconciliationRequestRepository struct{}

func NewReconciliationRequestRepository() *ReconciliationRequestRepository {
	return &ReconciliationRequestRepository{}
}

const reconciliationRequestSelect = `SELECT id::text, operation_id::text, requested_by_operator_id::text,
	state, claimed_by_worker_instance_id::text, claimed_by_worker_id,
	claimed_by_process_epoch::text, lease_id::text, result, error_code, error_message,
	requested_at, started_at, finished_at, created_at, updated_at
	FROM reconciliation_request`

func scanReconciliationRequest(row rowScanner) (ReconciliationRequest, error) {
	var req ReconciliationRequest
	var state string
	var claimedInstance, claimedWorker, claimedEpoch, leaseID, result, errorCode, errorMessage *string
	var startedAt, finishedAt *time.Time
	err := row.Scan(
		&req.ID, &req.OperationID, &req.RequestedByOperatorID,
		&state, &claimedInstance, &claimedWorker, &claimedEpoch, &leaseID,
		&result, &errorCode, &errorMessage,
		&req.RequestedAt, &startedAt, &finishedAt, &req.CreatedAt, &req.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReconciliationRequest{}, ErrOperationNotFound
	}
	if err != nil {
		return ReconciliationRequest{}, fmt.Errorf("scan reconciliation request: %w", err)
	}
	req.State = ReconciliationRequestState(state)
	req.ClaimedByWorkerInstanceID = claimedInstance
	req.ClaimedByWorkerID = claimedWorker
	req.ClaimedByProcessEpoch = claimedEpoch
	req.LeaseID = leaseID
	req.Result = result
	req.ErrorCode = errorCode
	req.ErrorMessage = errorMessage
	req.StartedAt = startedAt
	req.FinishedAt = finishedAt
	return req, nil
}

func (r *ReconciliationRequestRepository) Create(ctx context.Context, tx pgx.Tx, req ReconciliationRequest) error {
	_, err := tx.Exec(ctx, `INSERT INTO reconciliation_request
		(id, operation_id, requested_by_operator_id, state, requested_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5)`,
		req.ID, req.OperationID, req.RequestedByOperatorID, string(req.State), req.RequestedAt)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}

func (r *ReconciliationRequestRepository) Get(ctx context.Context, tx pgx.Tx, id string) (ReconciliationRequest, error) {
	return scanReconciliationRequest(tx.QueryRow(ctx, reconciliationRequestSelect+` WHERE id = $1::uuid`, id))
}

func (r *ReconciliationRequestRepository) GetActiveByOperation(ctx context.Context, tx pgx.Tx, operationID string) (ReconciliationRequest, error) {
	return scanReconciliationRequest(tx.QueryRow(ctx, reconciliationRequestSelect+`
		WHERE operation_id = $1::uuid AND state IN ('requested', 'claimed')
		ORDER BY requested_at DESC LIMIT 1`, operationID))
}

func (r *ReconciliationRequestRepository) Claim(ctx context.Context, tx pgx.Tx, id, workerInstanceID, workerID, processEpoch string) error {
	tag, err := tx.Exec(ctx, `UPDATE reconciliation_request
		SET state = 'claimed', claimed_by_worker_instance_id = $2::uuid,
			claimed_by_worker_id = $3, claimed_by_process_epoch = $4::uuid,
			started_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'requested'`,
		id, workerInstanceID, workerID, processEpoch)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseConflict
	}
	return nil
}

func (r *ReconciliationRequestRepository) ListRequested(ctx context.Context, q rowsQuerier, limit int) ([]ReconciliationRequest, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := q.Query(ctx, reconciliationRequestSelect+` WHERE state = 'requested' ORDER BY requested_at, id LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list reconciliation requests: %w", err)
	}
	defer rows.Close()
	result := make([]ReconciliationRequest, 0)
	for rows.Next() {
		req, err := scanReconciliationRequest(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, req)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reconciliation requests: %w", err)
	}
	return result, nil
}

func (r *ReconciliationRequestRepository) SetLease(ctx context.Context, tx pgx.Tx, id, leaseID string) error {
	tag, err := tx.Exec(ctx, `UPDATE reconciliation_request
		SET lease_id = $2::uuid, updated_at = clock_timestamp()
		WHERE id = $1::uuid`, id, leaseID)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrOperationNotFound
	}
	return nil
}

func (r *ReconciliationRequestRepository) Complete(ctx context.Context, tx pgx.Tx, id, result string) error {
	tag, err := tx.Exec(ctx, `UPDATE reconciliation_request
		SET state = 'completed', result = $2, finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'claimed'`, id, result)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseConflict
	}
	return nil
}

// FailClaimedByRecovery marks a claimed reconciliation request as failed when its
// lease has been recovered. It only affects requests still in claimed state and
// associated with the recovered operation/lease.
func (r *ReconciliationRequestRepository) FailClaimedByRecovery(ctx context.Context, tx pgx.Tx, operationID, leaseID, code, message string) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE reconciliation_request
		SET state = 'failed', result = 'failed', error_code = $3, error_message = $4,
			finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE operation_id = $1::uuid
		  AND state = 'claimed'
		  AND (lease_id IS NULL OR lease_id = $2::uuid)`, operationID, leaseID, code, message)
	if err != nil {
		return false, mapPgError(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (r *ReconciliationRequestRepository) Fail(ctx context.Context, tx pgx.Tx, id, code, message string) error {
	tag, err := tx.Exec(ctx, `UPDATE reconciliation_request
		SET state = 'failed', result = 'failed', error_code = $2, error_message = $3,
			finished_at = clock_timestamp(), updated_at = clock_timestamp()
		WHERE id = $1::uuid AND state = 'claimed'`, id, code, message)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseConflict
	}
	return nil
}
