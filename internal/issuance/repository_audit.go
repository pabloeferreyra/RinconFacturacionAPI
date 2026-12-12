package issuance

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type AuditRepository struct{}

func NewAuditRepository() *AuditRepository {
	return &AuditRepository{}
}

// LeaseStartedEvent records a successful lease admission. The event time comes
// from PostgreSQL, not from the caller.
type LeaseStartedEvent struct {
	ID                string
	OperationID       string
	LeaseID           string
	WorkerInstanceID  string
	MKVersion         int64
	CryptoEnvironment string
	CredentialID      string
	DEKVersion        int64
}

func (r *AuditRepository) InsertLeaseStarted(ctx context.Context, tx pgx.Tx, event LeaseStartedEvent) error {
	_, err := tx.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_worker_instance_id,
		 crypto_environment, mk_version, credential_id, dek_version,
		 worker_instance_id, lease_id, operation_id, result)
		VALUES ($1::uuid, 'lease_started', clock_timestamp(), 'worker', $2::uuid,
			$3, $4, $5::uuid, $6, $2::uuid, $7::uuid, $8::uuid, 'success')`,
		event.ID, event.WorkerInstanceID, event.CryptoEnvironment, event.MKVersion,
		event.CredentialID, event.DEKVersion, event.LeaseID, event.OperationID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditEvent, mapPgError(err))
	}
	return nil
}
