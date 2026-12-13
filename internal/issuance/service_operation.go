package issuance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errIdempotentInsertConflict = errors.New("idempotent insert conflict")

type CreateOperationCommand struct {
	TenantID           string
	ApplicationID      string
	FiscalCredentialID string
	ARCAEnvironment    ARCAEnvironment
	IssuerCUIT         string
	IdempotencyKey     string
	RequestHash        []byte
	RequestPayload     json.RawMessage
	CbteType           int
	PosNumber          int
	IssueDate          time.Time
}

type CreateOperationService struct {
	pool        *pgxpool.Pool
	operations  *OperationRepository
	credentials *FiscalCredentialRepository
	newID       func() (string, error)
}

func NewCreateOperationService(pool *pgxpool.Pool) *CreateOperationService {
	return &CreateOperationService{
		pool:        pool,
		operations:  NewOperationRepository(),
		credentials: NewFiscalCredentialRepository(),
		newID:       newOperationUUID,
	}
}

func (s *CreateOperationService) CreateOperation(ctx context.Context, command CreateOperationCommand) (Operation, error) {
	if s == nil || s.pool == nil {
		return Operation{}, fmt.Errorf("create operation service is not configured")
	}
	id, err := s.newID()
	if err != nil {
		return Operation{}, fmt.Errorf("generate operation id: %w", err)
	}
	operation := Operation{
		ID:                 id,
		TenantID:           command.TenantID,
		ApplicationID:      command.ApplicationID,
		FiscalCredentialID: command.FiscalCredentialID,
		ARCAEnvironment:    command.ARCAEnvironment,
		IssuerCUIT:         command.IssuerCUIT,
		IdempotencyKey:     command.IdempotencyKey,
		RequestHash:        command.RequestHash,
		RequestPayload:     command.RequestPayload,
		CbteType:           command.CbteType,
		PosNumber:          command.PosNumber,
		IssueDate:          command.IssueDate,
		State:              OperationPending,
		FenceGeneration:    0,
	}
	if err := ValidateOperation(operation); err != nil {
		return Operation{}, err
	}

	var result Operation
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		existing, err := s.operations.GetByIdempotencyKey(ctx, tx, command.TenantID, command.ApplicationID, command.IdempotencyKey)
		if err == nil {
			if !bytes.Equal(existing.RequestHash, command.RequestHash) {
				return ErrIdempotencyConflict
			}
			result = existing
			return nil
		}
		if !errors.Is(err, ErrOperationNotFound) {
			return err
		}
		if err := s.credentials.LockActiveForIssuance(ctx, tx, command.TenantID, command.FiscalCredentialID, command.ARCAEnvironment); err != nil {
			return err
		}
		var tenantCUIT string
		if err := tx.QueryRow(ctx, `SELECT t.cuit FROM tenant t
			JOIN fiscal_credential c ON c.tenant_id = t.id
			WHERE c.id = $1::uuid`, command.FiscalCredentialID).Scan(&tenantCUIT); err != nil {
			return err
		}
		if tenantCUIT != command.IssuerCUIT {
			return ErrInvalidFiscalCredential
		}
		if err := s.operations.Create(ctx, tx, operation); err != nil {
			if errors.Is(err, ErrIdempotencyConflict) {
				return errIdempotentInsertConflict
			}
			return err
		}
		created, err := s.operations.Get(ctx, tx, operation.ID)
		if err != nil {
			return err
		}
		result = created
		return nil
	})
	if errors.Is(err, errIdempotentInsertConflict) {
		return s.getExistingOperation(ctx, command)
	}
	if err != nil {
		return Operation{}, err
	}
	return result, nil
}

func (s *CreateOperationService) getExistingOperation(ctx context.Context, command CreateOperationCommand) (Operation, error) {
	var result Operation
	err := s.withinTx(ctx, func(tx pgx.Tx) error {
		existing, err := s.operations.GetByIdempotencyKey(ctx, tx, command.TenantID, command.ApplicationID, command.IdempotencyKey)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing.RequestHash, command.RequestHash) {
			return ErrIdempotencyConflict
		}
		result = existing
		return nil
	})
	if err != nil {
		return Operation{}, err
	}
	return result, nil
}

func (s *CreateOperationService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
