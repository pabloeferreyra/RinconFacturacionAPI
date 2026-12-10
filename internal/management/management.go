package management

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrNotFound     = errors.New("resource not found")
	ErrConflict     = errors.New("resource conflict")
	ErrInvalidActor = errors.New("invalid actor")
	ErrInvalidState = errors.New("invalid state")
	ErrValidation   = errors.New("invalid request")
	ErrPersistence  = errors.New("persistence failed")
	ErrAudit        = errors.New("audit failed")
)

type Actor struct {
	Type string
	ID   string
}

func (a Actor) validate() error {
	if a.Type != "operator" {
		return ErrInvalidActor
	}
	if !validUUID(a.ID) {
		return ErrInvalidActor
	}
	return nil
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validUUID(value string) bool {
	return uuidPattern.MatchString(value)
}

func nowUTC(f func() time.Time) time.Time {
	if f == nil {
		return time.Now().UTC()
	}
	return f().UTC()
}

type CreateApplicationRequest struct {
	Name string
}

type IssueAPIKeyRequest struct {
	ExpiresAt *time.Time
}

type RotateAPIKeyRequest struct {
	ExpiresAt *time.Time
}

type TenantResponse struct {
	ID         string     `json:"id"`
	CUIT       string     `json:"cuit"`
	State      string     `json:"state"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
}

type ApplicationResponse struct {
	ID         string     `json:"id"`
	TenantID   string     `json:"tenant_id"`
	Name       string     `json:"name"`
	State      string     `json:"state"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
}

type APIKeyResponse struct {
	ID              string     `json:"id"`
	ApplicationID   string     `json:"application_id"`
	TenantID        string     `json:"tenant_id"`
	KeyPrefix       string     `json:"key_prefix"`
	State           string     `json:"state"`
	HashKeyVersion  int16      `json:"hash_key_version"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokedReason   *string    `json:"revoked_reason,omitempty"`
	ReplacedByKeyID *string    `json:"replaced_by_key_id,omitempty"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}

type IssuedAPIKey struct {
	Key   APIKeyResponse `json:"key"`
	Token string         `json:"token"`
}

func validateApplicationName(name string) error {
	if name != strings.TrimSpace(name) {
		return ErrValidation
	}
	if utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 100 {
		return ErrValidation
	}
	return nil
}

func mapPgError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrNotFound
		case "23514":
			return ErrInvalidState
		}
	}
	return err
}

func validateExpiresAt(expiresAt *time.Time, now time.Time) error {
	if expiresAt == nil {
		return nil
	}
	if !expiresAt.After(now) {
		return ErrValidation
	}
	return nil
}
