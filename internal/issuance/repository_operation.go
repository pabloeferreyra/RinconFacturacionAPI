package issuance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type OperationRepository struct{}

func NewOperationRepository() *OperationRepository {
	return &OperationRepository{}
}

const operationSelect = `SELECT id::text, tenant_id::text, application_id::text,
	fiscal_credential_id::text, arca_environment, idempotency_key, request_hash,
	request_payload, cbte_type, pos_number, issue_date, state, fence_generation,
	processing_lease_id::text, processing_fence_generation, error_code, error_message,
	created_at, updated_at, started_processing_at, finished_at
	FROM invoice_operation`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOperation(row rowScanner) (Operation, error) {
	var operation Operation
	var environment, state string
	var payload []byte
	var startedProcessingAt, finishedAt *time.Time
	err := row.Scan(
		&operation.ID, &operation.TenantID, &operation.ApplicationID,
		&operation.FiscalCredentialID, &environment, &operation.IdempotencyKey,
		&operation.RequestHash, &payload, &operation.CbteType, &operation.PosNumber,
		&operation.IssueDate, &state, &operation.FenceGeneration,
		&operation.ProcessingLeaseID, &operation.ProcessingFenceGeneration,
		&operation.ErrorCode, &operation.ErrorMessage, &operation.CreatedAt,
		&operation.UpdatedAt, &startedProcessingAt, &finishedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Operation{}, ErrOperationNotFound
	}
	if err != nil {
		return Operation{}, fmt.Errorf("scan operation: %w", err)
	}
	operation.ARCAEnvironment = ARCAEnvironment(environment)
	operation.State = OperationState(state)
	operation.RequestPayload = json.RawMessage(payload)
	operation.StartedProcessingAt = startedProcessingAt
	operation.FinishedAt = finishedAt
	return operation, nil
}

func (r *OperationRepository) Get(ctx context.Context, tx pgx.Tx, id string) (Operation, error) {
	return scanOperation(tx.QueryRow(ctx, operationSelect+" WHERE id = $1::uuid", id))
}

func (r *OperationRepository) GetByIdempotencyKey(ctx context.Context, tx pgx.Tx, tenantID, applicationID, key string) (Operation, error) {
	return scanOperation(tx.QueryRow(ctx, operationSelect+`
		WHERE tenant_id = $1::uuid AND application_id = $2::uuid AND idempotency_key = $3`,
		tenantID, applicationID, key))
}

func (r *OperationRepository) Lock(ctx context.Context, tx pgx.Tx, id string) (Operation, error) {
	return scanOperation(tx.QueryRow(ctx, operationSelect+" WHERE id = $1::uuid FOR UPDATE", id))
}

// MarkProcessing moves the operation to processing with a new fence generation.
// It is conditional on the expected state and fence so that a concurrent writer
// cannot slip in between the lock and the update.
func (r *OperationRepository) MarkProcessing(ctx context.Context, tx pgx.Tx, id string, expectedState OperationState, expectedFence, fence int64, leaseID string) error {
	tag, err := tx.Exec(ctx, `UPDATE invoice_operation
		SET state = 'processing',
			fence_generation = fence_generation + 1,
			processing_lease_id = $1::uuid,
			processing_fence_generation = fence_generation + 1,
			started_processing_at = COALESCE(started_processing_at, clock_timestamp()),
			updated_at = clock_timestamp()
		WHERE id = $2::uuid AND state = $3 AND fence_generation = $4`,
		leaseID, id, string(expectedState), expectedFence)
	if err != nil {
		return mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseConflict
	}
	return nil
}

func (r *OperationRepository) Create(ctx context.Context, tx pgx.Tx, operation Operation) error {
	_, err := tx.Exec(ctx, `INSERT INTO invoice_operation
		(id, tenant_id, application_id, fiscal_credential_id, arca_environment,
		 idempotency_key, request_hash, request_payload, cbte_type, pos_number,
		 issue_date, state, fence_generation, processing_lease_id,
		 processing_fence_generation, error_code, error_message,
		 started_processing_at, finished_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, $8::jsonb,
			$9, $10, $11, $12, $13, $14::uuid, $15, $16, $17, $18, $19)`,
		operation.ID, operation.TenantID, operation.ApplicationID,
		operation.FiscalCredentialID, string(operation.ARCAEnvironment),
		operation.IdempotencyKey, operation.RequestHash, []byte(operation.RequestPayload),
		operation.CbteType, operation.PosNumber, operation.IssueDate,
		string(operation.State), operation.FenceGeneration, operation.ProcessingLeaseID,
		operation.ProcessingFenceGeneration, operation.ErrorCode, operation.ErrorMessage,
		operation.StartedProcessingAt, operation.FinishedAt,
	)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}
