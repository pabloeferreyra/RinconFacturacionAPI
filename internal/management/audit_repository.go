package management

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var cryptoRandRead = rand.Read

type AuditEvent struct {
	EventType          string
	OccurredAt         time.Time
	ActorType          string
	ActorID            string
	TenantID           *string
	ApplicationID      *string
	APIKeyID           *string
	FiscalCredentialID *string
	ARCAEnvironment    *string
	Result             string
	ReasonCode         *string
	AttemptedKeyID     *string
	AttemptedTenantID  *string
}

type AuditRepository struct{}

func NewAuditRepository() *AuditRepository {
	return &AuditRepository{}
}

func (r *AuditRepository) Insert(ctx context.Context, tx pgx.Tx, event AuditEvent) error {
	eventID, err := newUUID()
	if err != nil {
		return fmt.Errorf("generate audit event ID: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO api_audit_event
		(id, event_type, occurred_at, actor_type, actor_id, tenant_id, application_id, api_key_id,
		 fiscal_credential_id, arca_environment, result, reason_code, attempted_key_id, attempted_tenant_id)
		VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6::uuid, $7::uuid, $8::uuid, $9::uuid, $10, $11, $12, $13::uuid, $14::uuid)`,
		eventID, event.EventType, event.OccurredAt, event.ActorType, event.ActorID,
		ptrOrNil(event.TenantID), ptrOrNil(event.ApplicationID), ptrOrNil(event.APIKeyID),
		ptrOrNil(event.FiscalCredentialID), ptrOrNil(event.ARCAEnvironment),
		event.Result, ptrOrNil(event.ReasonCode), ptrOrNil(event.AttemptedKeyID), ptrOrNil(event.AttemptedTenantID),
	)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", mapPgError(err))
	}
	return nil
}

func ptrOrNil(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := cryptoRandRead(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := make([]byte, 32)
	hex.Encode(encoded, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}
