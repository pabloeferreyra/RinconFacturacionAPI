package issuance

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AcquireLeaseCommand identifies the operation, attempt kind and worker that ask
// for a processing lease.
type AcquireLeaseCommand struct {
	OperationID      string
	AttemptKind      AttemptKind
	WorkerInstanceID string
	WorkerID         string
	ProcessEpoch     string
}

// AcquiredLease is the result of a successful admission.
type AcquiredLease struct {
	Operation                Operation
	Attempt                  Attempt
	LeaseID                  string
	MKVersion                int64
	CryptoEnvironment        string
	OperationFenceGeneration int64
	CredentialVersion        int64
	DEKVersion               int64
	IssuerCUIT               string
	CbteNumber               *int64
}

type AcquireLeaseService struct {
	pool            *pgxpool.Pool
	operations      *OperationRepository
	credentials     *FiscalCredentialRepository
	leases          *LeaseRepository
	attempts        *AttemptRepository
	audit           *AuditRepository
	numberSequences *NumberSequenceRepository
	newID           func() (string, error)
}

func NewAcquireLeaseService(pool *pgxpool.Pool) *AcquireLeaseService {
	return &AcquireLeaseService{
		pool:            pool,
		operations:      NewOperationRepository(),
		credentials:     NewFiscalCredentialRepository(),
		leases:          NewLeaseRepository(),
		attempts:        NewAttemptRepository(),
		audit:           NewAuditRepository(),
		numberSequences: NewNumberSequenceRepository(),
		newID:           newOperationUUID,
	}
}

func validateAcquireLeaseCommand(command AcquireLeaseCommand) error {
	if !validUUID(command.OperationID) {
		return ErrValidation
	}
	if err := ValidateAttemptKind(command.AttemptKind); err != nil {
		return err
	}
	if !validUUID(command.WorkerInstanceID) ||
		!validUUID(command.ProcessEpoch) ||
		strings.TrimSpace(command.WorkerID) == "" {
		return ErrInvalidWorker
	}
	return nil
}

// AcquireLease admits one processing lease in a single READ COMMITTED
// transaction. Any failure rolls back the whole admission.
func (s *AcquireLeaseService) AcquireLease(ctx context.Context, command AcquireLeaseCommand) (AcquiredLease, error) {
	if s == nil || s.pool == nil {
		return AcquiredLease{}, fmt.Errorf("acquire lease service is not configured")
	}
	if err := validateAcquireLeaseCommand(command); err != nil {
		return AcquiredLease{}, err
	}

	ids, err := s.newIDs()
	if err != nil {
		return AcquiredLease{}, err
	}

	var result AcquiredLease
	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		operation, err := s.operations.Lock(ctx, tx, command.OperationID)
		if err != nil {
			return err
		}
		if err := ValidateStartProcessing(operation.State, command.AttemptKind); err != nil {
			return err
		}
		credential, err := s.credentials.LockAvailableForProcessing(
			ctx, tx, operation.TenantID, operation.FiscalCredentialID, operation.ARCAEnvironment)
		if err != nil {
			return err
		}
		admission, err := s.leases.LockAdmission(ctx, tx, AdmissionRequest{
			CredentialID:      credential.CredentialID,
			DEKVersion:        credential.DEKVersion,
			CryptoEnvironment: credential.CryptoEnvironment,
			WorkerInstanceID:  command.WorkerInstanceID,
			WorkerID:          command.WorkerID,
			ProcessEpoch:      command.ProcessEpoch,
		})
		if err != nil {
			return err
		}

		fence := operation.FenceGeneration + 1
		if err := s.leases.Create(ctx, tx, Lease{
			ID:                       ids.lease,
			CryptoEnvironment:        admission.CryptoEnvironment,
			MKVersion:                admission.MKVersion,
			OperationID:              operation.ID,
			WorkerInstanceID:         command.WorkerInstanceID,
			WorkerID:                 command.WorkerID,
			ProcessEpoch:             command.ProcessEpoch,
			OperationFenceGeneration: fence,
		}); err != nil {
			return err
		}

		if err := s.operations.MarkProcessing(ctx, tx,
			operation.ID, operation.State, operation.FenceGeneration, fence, ids.lease); err != nil {
			return err
		}

		if command.AttemptKind == AttemptIssuance && operation.CbteNumber == nil {
			if _, err := s.numberSequences.Assign(ctx, tx, AssignNumberRequest{
				NumberSequenceIdentity: NumberSequenceIdentity{
					IssuerCUIT:      operation.IssuerCUIT,
					ARCAEnvironment: operation.ARCAEnvironment,
					PosNumber:       operation.PosNumber,
					CbteType:        operation.CbteType,
				},
				OperationID: operation.ID,
			}); err != nil {
				return err
			}
		}

		number, err := s.attempts.NextNumber(ctx, tx, operation.ID)
		if err != nil {
			return err
		}
		attempt := Attempt{
			ID:                       ids.attempt,
			OperationID:              operation.ID,
			AttemptNumber:            number,
			AttemptKind:              command.AttemptKind,
			Status:                   AttemptStarted,
			StartedAt:                time.Now().UTC(),
			ProcessingLeaseID:        &ids.lease,
			OperationFenceGeneration: &fence,
		}
		if err := ValidateAttempt(attempt); err != nil {
			return err
		}
		if err := s.attempts.Create(ctx, tx, attempt); err != nil {
			return err
		}

		if err := s.audit.InsertLeaseStarted(ctx, tx, LeaseStartedEvent{
			ID:                ids.audit,
			OperationID:       operation.ID,
			LeaseID:           ids.lease,
			WorkerInstanceID:  command.WorkerInstanceID,
			MKVersion:         admission.MKVersion,
			CryptoEnvironment: admission.CryptoEnvironment,
			CredentialID:      credential.CredentialID,
			DEKVersion:        credential.DEKVersion,
		}); err != nil {
			return err
		}

		updated, err := s.operations.Get(ctx, tx, operation.ID)
		if err != nil {
			return err
		}
		result = AcquiredLease{
			Operation:                updated,
			Attempt:                  attempt,
			LeaseID:                  ids.lease,
			MKVersion:                admission.MKVersion,
			CryptoEnvironment:        admission.CryptoEnvironment,
			OperationFenceGeneration: fence,
			CredentialVersion:        credential.Version,
			DEKVersion:               credential.DEKVersion,
			IssuerCUIT:               updated.IssuerCUIT,
			CbteNumber:               updated.CbteNumber,
		}
		return nil
	})
	if err != nil {
		return AcquiredLease{}, err
	}
	return result, nil
}

type acquiredIDs struct {
	lease   string
	attempt string
	audit   string
}

func (s *AcquireLeaseService) newIDs() (acquiredIDs, error) {
	var ids acquiredIDs
	for _, target := range []*string{&ids.lease, &ids.attempt, &ids.audit} {
		id, err := s.newID()
		if err != nil {
			return acquiredIDs{}, fmt.Errorf("generate lease identifier: %w", err)
		}
		*target = id
	}
	return ids, nil
}

func (s *AcquireLeaseService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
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
