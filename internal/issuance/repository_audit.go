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

// systemActorID is the stable identity reserved for the automatic recovery
// process. mk_audit_event.actor_id has no foreign key.
const systemActorID = "00000000-0000-4000-8000-000000000001"

// LeaseResolvedEvent records an automatic recovery of an expired lease. The
// event time comes from PostgreSQL.
type LeaseResolvedEvent struct {
	ID                string
	OperationID       string
	LeaseID           string
	WorkerInstanceID  string
	MKVersion         int64
	CryptoEnvironment string
}

func (r *AuditRepository) InsertLeaseResolved(ctx context.Context, tx pgx.Tx, event LeaseResolvedEvent) error {
	_, err := tx.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_id, crypto_environment,
		 mk_version, worker_instance_id, lease_id, operation_id, result)
		VALUES ($1::uuid, 'lease_resolved', clock_timestamp(), 'automated', $2::uuid,
			$3, $4, $5::uuid, $6::uuid, $7::uuid, 'success')`,
		event.ID, systemActorID, event.CryptoEnvironment, event.MKVersion,
		event.WorkerInstanceID, event.LeaseID, event.OperationID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditEvent, mapPgError(err))
	}
	return nil
}

// InvoiceAuthorizedEvent records the authorization that ended one processing
// lease. It is written in the same transaction as the invoice and the
// operation transition.
type InvoiceAuthorizedEvent struct {
	ID                string
	OperationID       string
	LeaseID           string
	WorkerInstanceID  string
	MKVersion         int64
	CryptoEnvironment string
	CredentialID      string
}

// InsertInvoiceAuthorized records the fiscal authorization of an operation.
// The event time comes from PostgreSQL.
func (r *AuditRepository) InsertInvoiceAuthorized(ctx context.Context, tx pgx.Tx, event InvoiceAuthorizedEvent) error {
	_, err := tx.Exec(ctx, `INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_worker_instance_id,
		 crypto_environment, mk_version, credential_id, worker_instance_id,
		 lease_id, operation_id, result)
		VALUES ($1::uuid, 'invoice_authorized', clock_timestamp(), 'worker', $2::uuid,
			$3, $4, $5::uuid, $2::uuid, $6::uuid, $7::uuid, 'success')`,
		event.ID, event.WorkerInstanceID, event.CryptoEnvironment, event.MKVersion,
		event.CredentialID, event.LeaseID, event.OperationID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditEvent, mapPgError(err))
	}
	return nil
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
