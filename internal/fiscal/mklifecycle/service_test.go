package mklifecycle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
)

const (
	testOperatorID = "44444444-4444-4444-8444-444444444444"
	testEnv        = "production"
)

type fakeKeys struct {
	environment string
	key         []byte
	err         error
	used        []uint32
}

func (f *fakeKeys) WithKey(version uint32, fn func([]byte) error) error {
	f.used = append(f.used, version)
	if f.err != nil {
		return f.err
	}
	key := f.key
	if key == nil {
		key = bytes.Repeat([]byte{0x42}, keyring.KeySize)
	}
	return fn(append([]byte(nil), key...))
}

func (f *fakeKeys) Environment() string { return f.environment }

type fakeStore struct {
	operatorState string
	operatorErr   error
	lifecycle     func() (string, bool, error)
	insertResult  bool
	insertErr     error
	insertCalls   int
	lockCalls     int
}

func (f *fakeStore) LockOperator(context.Context, pgx.Tx, string) (string, error) {
	if f.operatorErr != nil {
		return "", f.operatorErr
	}
	if f.operatorState == "" {
		return "active", nil
	}
	return f.operatorState, nil
}

func (f *fakeStore) LockLifecycle(context.Context, pgx.Tx, string, int64) (string, bool, error) {
	f.lockCalls++
	if f.lifecycle != nil {
		return f.lifecycle()
	}
	return "", false, nil
}

func (f *fakeStore) InsertLifecycle(context.Context, pgx.Tx, string, int64) (bool, error) {
	f.insertCalls++
	if f.insertErr != nil {
		return false, f.insertErr
	}
	return f.insertResult, nil
}

type fakeAudit struct {
	events []AuditEvent
	err    error
}

func (f *fakeAudit) InsertMKEvent(_ context.Context, _ pgx.Tx, event AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, event)
	return nil
}

func testService(keys Keys, store Store, audit Audit) *Service {
	service := NewWith(nil, keys, store, audit)
	service.within = func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) }
	counter := 0
	service.newUUID = func() (string, error) {
		counter++
		return fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", counter), nil
	}
	return service
}

func defaultRequest() Request {
	return Request{CryptoEnvironment: testEnv, MKVersion: 1, OperatorID: testOperatorID}
}

func TestActivateCreatesLifecycleAndAudit(t *testing.T) {
	keys := &fakeKeys{environment: testEnv}
	store := &fakeStore{insertResult: true}
	audit := &fakeAudit{}
	result, err := testService(keys, store, audit).Activate(context.Background(), defaultRequest())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Created || result.State != "active" || result.CryptoEnvironment != testEnv || result.MKVersion != 1 {
		t.Fatalf("result = %+v", result)
	}
	if len(keys.used) != 1 || keys.used[0] != 1 {
		t.Fatalf("keys used = %v", keys.used)
	}
	if store.insertCalls != 1 {
		t.Fatalf("insert calls = %d", store.insertCalls)
	}
	if len(audit.events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(audit.events))
	}
	wantTypes := []string{"mk_provisioned", "mk_activated"}
	for i, event := range audit.events {
		if event.EventType != wantTypes[i] || event.ActorID != testOperatorID ||
			event.CryptoEnvironment != testEnv || event.MKVersion != 1 || event.ID == "" {
			t.Fatalf("event %d = %+v", i, event)
		}
	}
}

func TestActivateIsIdempotentOnlyWhenAlreadyActive(t *testing.T) {
	store := &fakeStore{
		lifecycle: func() (string, bool, error) { return "active", true, nil },
	}
	audit := &fakeAudit{}
	result, err := testService(&fakeKeys{environment: testEnv}, store, audit).Activate(context.Background(), defaultRequest())
	if err != nil {
		t.Fatal(err)
	}
	if result.Created || result.State != "active" {
		t.Fatalf("result = %+v", result)
	}
	if store.insertCalls != 0 || len(audit.events) != 0 {
		t.Fatalf("idempotent activation wrote rows: insert=%d audit=%d", store.insertCalls, len(audit.events))
	}
}

func TestActivateRejectsIncompatibleStates(t *testing.T) {
	for _, state := range []string{"retiring", "retired", "destroyed"} {
		t.Run(state, func(t *testing.T) {
			store := &fakeStore{
				lifecycle: func() (string, bool, error) { return state, true, nil },
			}
			audit := &fakeAudit{}
			_, err := testService(&fakeKeys{environment: testEnv}, store, audit).Activate(context.Background(), defaultRequest())
			if !errors.Is(err, ErrIncompatibleState) {
				t.Fatalf("error = %v, want %v", err, ErrIncompatibleState)
			}
			if store.insertCalls != 0 || len(audit.events) != 0 {
				t.Fatalf("incompatible state was modified: insert=%d audit=%d", store.insertCalls, len(audit.events))
			}
		})
	}
}

func TestActivateConflictRechecksState(t *testing.T) {
	calls := 0
	store := &fakeStore{
		insertResult: false,
		lifecycle: func() (string, bool, error) {
			calls++
			if calls == 1 {
				return "", false, nil
			}
			return "active", true, nil
		},
	}
	audit := &fakeAudit{}
	result, err := testService(&fakeKeys{environment: testEnv}, store, audit).Activate(context.Background(), defaultRequest())
	if err != nil {
		t.Fatal(err)
	}
	if result.Created || result.State != "active" {
		t.Fatalf("result = %+v", result)
	}
	if len(audit.events) != 0 {
		t.Fatalf("audit events = %d, want 0", len(audit.events))
	}
}

func TestActivateConflictWithIncompatibleStateFails(t *testing.T) {
	calls := 0
	store := &fakeStore{
		insertResult: false,
		lifecycle: func() (string, bool, error) {
			calls++
			if calls == 1 {
				return "", false, nil
			}
			return "retiring", true, nil
		},
	}
	_, err := testService(&fakeKeys{environment: testEnv}, store, &fakeAudit{}).Activate(context.Background(), defaultRequest())
	if !errors.Is(err, ErrIncompatibleState) {
		t.Fatalf("error = %v, want %v", err, ErrIncompatibleState)
	}
}

func TestActivateRejectsMissingOrInvalidKey(t *testing.T) {
	t.Run("missing version", func(t *testing.T) {
		keys := &fakeKeys{environment: testEnv, err: keyring.ErrMKNotFound}
		store := &fakeStore{}
		_, err := testService(keys, store, &fakeAudit{}).Activate(context.Background(), defaultRequest())
		if !errors.Is(err, keyring.ErrMKNotFound) {
			t.Fatalf("error = %v, want %v", err, keyring.ErrMKNotFound)
		}
		if store.insertCalls != 0 || store.lockCalls != 0 {
			t.Fatal("database was accessed without a valid MK")
		}
	})
	t.Run("short material", func(t *testing.T) {
		keys := &fakeKeys{environment: testEnv, key: bytes.Repeat([]byte{0x42}, 16)}
		_, err := testService(keys, &fakeStore{}, &fakeAudit{}).Activate(context.Background(), defaultRequest())
		if !errors.Is(err, ErrMKMaterialInvalid) {
			t.Fatalf("error = %v, want %v", err, ErrMKMaterialInvalid)
		}
	})
	t.Run("zero material", func(t *testing.T) {
		keys := &fakeKeys{environment: testEnv, key: make([]byte, keyring.KeySize)}
		_, err := testService(keys, &fakeStore{}, &fakeAudit{}).Activate(context.Background(), defaultRequest())
		if !errors.Is(err, ErrMKMaterialInvalid) {
			t.Fatalf("error = %v, want %v", err, ErrMKMaterialInvalid)
		}
	})
}

func TestActivateRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		req  Request
	}{
		{"environment", Request{CryptoEnvironment: "Production!", MKVersion: 1, OperatorID: testOperatorID}},
		{"zero version", Request{CryptoEnvironment: testEnv, MKVersion: 0, OperatorID: testOperatorID}},
		{"operator", Request{CryptoEnvironment: testEnv, MKVersion: 1, OperatorID: "not-a-uuid"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := testService(&fakeKeys{environment: testEnv}, &fakeStore{}, &fakeAudit{}).Activate(context.Background(), tt.req)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidInput)
			}
		})
	}
}

func TestActivateRejectsEnvironmentMismatch(t *testing.T) {
	_, err := testService(&fakeKeys{environment: "staging"}, &fakeStore{}, &fakeAudit{}).Activate(context.Background(), defaultRequest())
	if !errors.Is(err, ErrEnvironmentMismatch) {
		t.Fatalf("error = %v, want %v", err, ErrEnvironmentMismatch)
	}
}

func TestActivateRejectsOperatorErrors(t *testing.T) {
	for _, tt := range []struct {
		name  string
		store *fakeStore
		want  error
	}{
		{"not found", &fakeStore{operatorErr: ErrOperatorNotFound}, ErrOperatorNotFound},
		{"disabled", &fakeStore{operatorState: "disabled"}, ErrOperatorDisabled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			audit := &fakeAudit{}
			_, err := testService(&fakeKeys{environment: testEnv}, tt.store, audit).Activate(context.Background(), defaultRequest())
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if tt.store.insertCalls != 0 || len(audit.events) != 0 {
				t.Fatal("lifecycle was modified for an invalid operator")
			}
		})
	}
}

func TestActivatePropagatesPersistenceAndAuditFailures(t *testing.T) {
	t.Run("insert failure", func(t *testing.T) {
		store := &fakeStore{insertErr: errors.New("sql failure")}
		_, err := testService(&fakeKeys{environment: testEnv}, store, &fakeAudit{}).Activate(context.Background(), defaultRequest())
		if !errors.Is(err, ErrPersistence) {
			t.Fatalf("error = %v, want %v", err, ErrPersistence)
		}
	})
	t.Run("audit failure", func(t *testing.T) {
		store := &fakeStore{insertResult: true}
		audit := &fakeAudit{err: errors.New("audit failure")}
		_, err := testService(&fakeKeys{environment: testEnv}, store, audit).Activate(context.Background(), defaultRequest())
		if !errors.Is(err, ErrAudit) {
			t.Fatalf("error = %v, want %v", err, ErrAudit)
		}
	})
}

func TestActivateErrorsDoNotExposeSecretMaterial(t *testing.T) {
	secret := "7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b"
	key := bytes.Repeat([]byte{0x7b}, keyring.KeySize)
	store := &fakeStore{insertResult: true}
	audit := &fakeAudit{err: errors.New("audit failure")}
	_, err := testService(&fakeKeys{environment: testEnv, key: key}, store, audit).Activate(context.Background(), defaultRequest())
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(strings.ToUpper(err.Error()), strings.ToUpper(secret)) {
		t.Fatal("error exposed MK material")
	}

	_, shortErr := testService(&fakeKeys{environment: testEnv, key: []byte(secret)}, &fakeStore{}, &fakeAudit{}).
		Activate(context.Background(), defaultRequest())
	if shortErr == nil || strings.Contains(shortErr.Error(), secret) {
		t.Fatalf("short-key error exposed MK material or did not fail: %v", shortErr)
	}
}

func TestKeyringRejectsMissingAndMalformedSecretsBeforeActivation(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		_, err := keyring.Load(keyring.Config{Directory: t.TempDir(), Environment: testEnv, Versions: []uint32{1}})
		if !errors.Is(err, keyring.ErrSecretMissing) {
			t.Fatalf("error = %v, want %v", err, keyring.ErrSecretMissing)
		}
	})
	t.Run("malformed format", func(t *testing.T) {
		dir := t.TempDir()
		const malformed = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
		if err := os.WriteFile(filepath.Join(dir, keyring.SecretName(testEnv, 1)), []byte(malformed), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := keyring.Load(keyring.Config{Directory: dir, Environment: testEnv, Versions: []uint32{1}})
		if !errors.Is(err, keyring.ErrSecretInvalid) {
			t.Fatalf("error = %v, want %v", err, keyring.ErrSecretInvalid)
		}
		if strings.Contains(err.Error(), malformed) {
			t.Fatal("error exposed secret content")
		}
	})
}
