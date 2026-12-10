package admin

import (
	"net"
	"time"
)

type Operator struct {
	ID                string
	Username          string
	PasswordHash      string
	Role              string
	State             string
	PasswordChangedAt time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
	DisabledAt        *time.Time
}

type Session struct {
	ID            string
	OperatorID    string
	TokenHash     []byte
	CSRFTokenHash []byte
	CreatedAt     time.Time
	LastSeenAt    time.Time
	ExpiresAt     time.Time
	IdleExpiresAt time.Time
	RevokedAt     *time.Time
	RevokeReason  *string
	ClientIP      *net.IP
	UserAgent     *string
}

type AuditEvent struct {
	ID               string
	EventType        string
	OccurredAt       time.Time
	Result           string
	ActorOperatorID  *string
	TargetOperatorID *string
	SessionID        *string
	Username         *string
	ClientIP         *string
	UserAgent        *string
	ReasonCode       *string
}

type ThrottleRecord struct {
	KeyType         string
	KeyValue        string
	WindowStartedAt time.Time
	FailedCount     int
	LockedUntil     *time.Time
	UpdatedAt       time.Time
}
