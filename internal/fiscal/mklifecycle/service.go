package mklifecycle

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
)

var (
	ErrInvalidInput        = errors.New("invalid MK lifecycle request")
	ErrOperatorNotFound    = errors.New("operator not found")
	ErrOperatorDisabled    = errors.New("operator is disabled")
	ErrEnvironmentMismatch = errors.New("keyring environment does not match the requested environment")
	ErrMKMaterialInvalid   = errors.New("MK material is invalid")
	ErrIncompatibleState   = errors.New("MK version exists in an incompatible state")
	ErrPersistence         = errors.New("MK lifecycle persistence failed")
	ErrAudit               = errors.New("MK lifecycle audit failed")
)

// Request identifies the MK version to register and activate.
type Request struct {
	CryptoEnvironment string
	MKVersion         uint32
	OperatorID        string
}

// Result describes the resulting lifecycle state. It contains no secret material.
type Result struct {
	CryptoEnvironment string
	MKVersion         uint32
	State             string
	Created           bool
}

// AuditEvent is one append-only mk_audit_event row for an MK lifecycle event.
type AuditEvent struct {
	ID                string
	EventType         string
	ActorID           string
	CryptoEnvironment string
	MKVersion         int64
}

// Store isolates lifecycle persistence inside the caller's transaction.
type Store interface {
	LockOperator(ctx context.Context, tx pgx.Tx, operatorID string) (string, error)
	LockLifecycle(ctx context.Context, tx pgx.Tx, cryptoEnvironment string, mkVersion int64) (string, bool, error)
	InsertLifecycle(ctx context.Context, tx pgx.Tx, cryptoEnvironment string, mkVersion int64) (bool, error)
}

// Audit isolates append-only audit writes inside the caller's transaction.
type Audit interface {
	InsertMKEvent(ctx context.Context, tx pgx.Tx, event AuditEvent) error
}

// Keys is the approved keyring provider.
type Keys interface {
	WithKey(uint32, func([]byte) error) error
	Environment() string
}

type Service struct {
	pool    *pgxpool.Pool
	keys    Keys
	store   Store
	audit   Audit
	newUUID func() (string, error)
	within  func(context.Context, func(pgx.Tx) error) error
}

func New(pool *pgxpool.Pool, keys Keys) *Service {
	repository := NewRepository()
	service := &Service{
		pool:    pool,
		keys:    keys,
		store:   repository,
		audit:   repository,
		newUUID: newUUID,
	}
	service.within = service.withinTx
	return service
}

// NewWith wires explicit dependencies for tests and controlled callers.
func NewWith(pool *pgxpool.Pool, keys Keys, store Store, audit Audit) *Service {
	service := New(pool, keys)
	service.store = store
	service.audit = audit
	return service
}

// Activate validates the loaded MK and registers it as active. It is idempotent
// only when the version already exists in state active. Any other existing
// state is rejected without modification. Lifecycle and audit rows commit or
// roll back together.
func (s *Service) Activate(ctx context.Context, request Request) (Result, error) {
	if s == nil || s.keys == nil || s.store == nil || s.audit == nil || s.within == nil {
		return Result{}, fmt.Errorf("%w: service is not configured", ErrInvalidInput)
	}
	environment := strings.TrimSpace(request.CryptoEnvironment)
	if err := keyring.ValidateEnvironment(environment); err != nil {
		return Result{}, fmt.Errorf("%w: crypto environment", ErrInvalidInput)
	}
	if request.MKVersion < keyring.MinVersion {
		return Result{}, fmt.Errorf("%w: MK version", ErrInvalidInput)
	}
	operatorID := strings.TrimSpace(request.OperatorID)
	if _, err := keyring.ParseUUID(operatorID); err != nil {
		return Result{}, fmt.Errorf("%w: operator id", ErrInvalidInput)
	}
	if s.keys.Environment() != environment {
		return Result{}, ErrEnvironmentMismatch
	}
	if err := s.validateKey(request.MKVersion); err != nil {
		return Result{}, err
	}

	var result Result
	err := s.within(ctx, func(tx pgx.Tx) error {
		operatorState, err := s.store.LockOperator(ctx, tx, operatorID)
		if err != nil {
			return err
		}
		if operatorState != "active" {
			return ErrOperatorDisabled
		}

		state, exists, err := s.store.LockLifecycle(ctx, tx, environment, int64(request.MKVersion))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPersistence, err)
		}
		if exists {
			if state != "active" {
				return fmt.Errorf("%w: state is %s", ErrIncompatibleState, state)
			}
			result = Result{
				CryptoEnvironment: environment,
				MKVersion:         request.MKVersion,
				State:             state,
				Created:           false,
			}
			return nil
		}

		inserted, err := s.store.InsertLifecycle(ctx, tx, environment, int64(request.MKVersion))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPersistence, err)
		}
		if !inserted {
			// A concurrent transaction created the row first. Under READ
			// COMMITTED, the following read sees the committed row.
			state, exists, err = s.store.LockLifecycle(ctx, tx, environment, int64(request.MKVersion))
			if err != nil {
				return fmt.Errorf("%w: %v", ErrPersistence, err)
			}
			if !exists {
				return fmt.Errorf("%w: lifecycle row is missing after conflict", ErrPersistence)
			}
			if state != "active" {
				return fmt.Errorf("%w: state is %s", ErrIncompatibleState, state)
			}
			result = Result{
				CryptoEnvironment: environment,
				MKVersion:         request.MKVersion,
				State:             state,
				Created:           false,
			}
			return nil
		}

		for _, eventType := range []string{"mk_provisioned", "mk_activated"} {
			id, err := s.newUUID()
			if err != nil {
				return fmt.Errorf("%w: generate audit id", ErrPersistence)
			}
			if err := s.audit.InsertMKEvent(ctx, tx, AuditEvent{
				ID:                id,
				EventType:         eventType,
				ActorID:           operatorID,
				CryptoEnvironment: environment,
				MKVersion:         int64(request.MKVersion),
			}); err != nil {
				return fmt.Errorf("%w: %v", ErrAudit, err)
			}
		}
		result = Result{
			CryptoEnvironment: environment,
			MKVersion:         request.MKVersion,
			State:             "active",
			Created:           true,
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func (s *Service) validateKey(version uint32) error {
	err := s.keys.WithKey(version, func(key []byte) error {
		if len(key) != keyring.KeySize {
			return ErrMKMaterialInvalid
		}
		for _, b := range key {
			if b != 0 {
				return nil
			}
		}
		return ErrMKMaterialInvalid
	})
	if err != nil {
		if errors.Is(err, ErrMKMaterialInvalid) {
			return err
		}
		return fmt.Errorf("load MK version %d: %w", version, err)
	}
	return nil
}

func (s *Service) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	if s.pool == nil {
		return fmt.Errorf("%w: PostgreSQL is not configured", ErrPersistence)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin transaction", ErrPersistence)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit", ErrPersistence)
	}
	return nil
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
