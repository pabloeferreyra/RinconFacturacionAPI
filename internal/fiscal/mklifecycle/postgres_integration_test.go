package mklifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupMKLifecycleIntegration(t *testing.T) (context.Context, *pgxpool.Pool, func()) {
	t.Helper()
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("mk_lifecycle_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		_ = db.Close()
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		_ = db.Close()
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := migrator.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		_, _ = migrator.Close()
		_ = db.Close()
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	cleanup := func() {
		_, _ = migrator.Close()
		_ = db.Close()
		pool.Close()
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	}
	return ctx, pool, cleanup
}

func loadIntegrationKeys(t *testing.T, versions ...uint32) *keyring.Provider {
	t.Helper()
	dir := t.TempDir()
	for _, version := range versions {
		byteValue := byte(0x40 + version)
		content := ""
		for i := 0; i < keyring.KeySize; i++ {
			content += fmt.Sprintf("%02x", byteValue)
		}
		name := keyring.SecretName(testEnv, version)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := keyring.Load(keyring.Config{Directory: dir, Environment: testEnv, Versions: versions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	return keys
}

type failingIntegrationAudit struct{}

func (failingIntegrationAudit) InsertMKEvent(context.Context, pgx.Tx, AuditEvent) error {
	return errors.New("forced audit failure")
}

func TestPostgresMKLifecycleActivation(t *testing.T) {
	ctx, pool, cleanup := setupMKLifecycleIntegration(t)
	defer cleanup()

	if _, err := pool.Exec(ctx, `INSERT INTO operator(id, username, password_hash, role, state, disabled_at) VALUES
		('44444444-4444-4444-8444-444444444444', 'activator', 'hash', 'admin', 'active', NULL),
		('55555555-5555-4555-8555-555555555555', 'disabled', 'hash', 'admin', 'disabled', now())`); err != nil {
		t.Fatal(err)
	}
	keys := loadIntegrationKeys(t, 1, 2)
	request := defaultRequest()

	t.Run("audit failure rolls back lifecycle", func(t *testing.T) {
		service := NewWith(pool, keys, NewRepository(), failingIntegrationAudit{})
		_, err := service.Activate(ctx, request)
		if !errors.Is(err, ErrAudit) {
			t.Fatalf("error = %v, want %v", err, ErrAudit)
		}
		assertMKLifecycleCount(t, ctx, pool, testEnv, 1, 0)
		assertMKAuditCount(t, ctx, pool, testEnv, 1, 0)
	})

	t.Run("successful activation", func(t *testing.T) {
		result, err := New(pool, keys).Activate(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Created || result.State != "active" {
			t.Fatalf("result = %+v", result)
		}
		var state string
		var fence int64
		if err := pool.QueryRow(ctx, `SELECT state, fence_generation::bigint FROM mk_lifecycle
			WHERE crypto_environment=$1 AND mk_version=$2`, testEnv, 1).Scan(&state, &fence); err != nil {
			t.Fatal(err)
		}
		if state != "active" || fence != 0 {
			t.Fatalf("lifecycle = %s/%d", state, fence)
		}
		assertMKAuditCount(t, ctx, pool, testEnv, 1, 2)
		var events, actors, results string
		var distinctIDs int
		if err := pool.QueryRow(ctx, `SELECT string_agg(event_type, ',' ORDER BY event_type),
				string_agg(DISTINCT actor_type || ':' || actor_id::text || ':' || crypto_environment || ':' || mk_version::text, ','),
				string_agg(DISTINCT result, ','), count(DISTINCT id)
			FROM mk_audit_event WHERE crypto_environment=$1 AND mk_version=$2`,
			testEnv, 1).Scan(&events, &actors, &results, &distinctIDs); err != nil {
			t.Fatal(err)
		}
		if events != "mk_activated,mk_provisioned" || results != "success" || distinctIDs != 2 ||
			actors != "operator:"+testOperatorID+":"+testEnv+":1" {
			t.Fatalf("audit = events=%s actors=%s results=%s ids=%d", events, actors, results, distinctIDs)
		}
	})

	t.Run("idempotent activation does not write new rows or events", func(t *testing.T) {
		result, err := New(pool, keys).Activate(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if result.Created || result.State != "active" {
			t.Fatalf("result = %+v", result)
		}
		assertMKLifecycleCount(t, ctx, pool, testEnv, 1, 1)
		assertMKAuditCount(t, ctx, pool, testEnv, 1, 2)
	})

	t.Run("incompatible existing state is rejected without changes", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `INSERT INTO mk_lifecycle
			(crypto_environment, mk_version, state, fence_generation, retired_at)
			VALUES ($1, 2, 'retiring', 1, now())`, testEnv); err != nil {
			t.Fatal(err)
		}
		_, err := New(pool, keys).Activate(ctx, Request{CryptoEnvironment: testEnv, MKVersion: 2, OperatorID: testOperatorID})
		if !errors.Is(err, ErrIncompatibleState) {
			t.Fatalf("error = %v, want %v", err, ErrIncompatibleState)
		}
		var state, fence string
		if err := pool.QueryRow(ctx, `SELECT state, fence_generation::text FROM mk_lifecycle
			WHERE crypto_environment=$1 AND mk_version=2`, testEnv).Scan(&state, &fence); err != nil {
			t.Fatal(err)
		}
		if state != "retiring" || fence != "1" {
			t.Fatalf("lifecycle changed to %s/%s", state, fence)
		}
		assertMKAuditCount(t, ctx, pool, testEnv, 2, 0)
	})

	t.Run("missing secret is rejected before persistence", func(t *testing.T) {
		_, err := New(pool, keys).Activate(ctx, Request{CryptoEnvironment: testEnv, MKVersion: 3, OperatorID: testOperatorID})
		if !errors.Is(err, keyring.ErrMKNotFound) {
			t.Fatalf("error = %v, want %v", err, keyring.ErrMKNotFound)
		}
		assertMKLifecycleCount(t, ctx, pool, testEnv, 3, 0)
		assertMKAuditCount(t, ctx, pool, testEnv, 3, 0)
	})

	t.Run("invalid operator is rejected", func(t *testing.T) {
		unknown := Request{CryptoEnvironment: testEnv, MKVersion: 1, OperatorID: "99999999-9999-4999-8999-999999999999"}
		if _, err := New(pool, keys).Activate(ctx, unknown); !errors.Is(err, ErrOperatorNotFound) {
			t.Fatalf("unknown operator error = %v, want %v", err, ErrOperatorNotFound)
		}
		disabled := Request{CryptoEnvironment: testEnv, MKVersion: 1, OperatorID: "55555555-5555-4555-8555-555555555555"}
		if _, err := New(pool, keys).Activate(ctx, disabled); !errors.Is(err, ErrOperatorDisabled) {
			t.Fatalf("disabled operator error = %v, want %v", err, ErrOperatorDisabled)
		}
		assertMKLifecycleCount(t, ctx, pool, testEnv, 1, 1)
		assertMKAuditCount(t, ctx, pool, testEnv, 1, 2)
	})
}

func TestPostgresMKLifecycleConcurrentActivation(t *testing.T) {
	ctx, pool, cleanup := setupMKLifecycleIntegration(t)
	defer cleanup()

	if _, err := pool.Exec(ctx, `INSERT INTO operator(id, username, password_hash, role, state, disabled_at)
		VALUES ('44444444-4444-4444-8444-444444444444', 'concurrent', 'hash', 'admin', 'active', NULL)`); err != nil {
		t.Fatal(err)
	}
	keys := loadIntegrationKeys(t, 1)
	request := Request{CryptoEnvironment: testEnv, MKVersion: 1, OperatorID: testOperatorID}

	type outcome struct {
		result Result
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	var ready sync.WaitGroup
	ready.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			ready.Done()
			<-start
			result, err := New(pool, keys).Activate(ctx, request)
			outcomes <- outcome{result: result, err: err}
		}()
	}
	ready.Wait()
	close(start)

	createdCount := 0
	for i := 0; i < 2; i++ {
		out := <-outcomes
		if out.err != nil {
			t.Fatalf("concurrent activation failed: %v", out.err)
		}
		if out.result.State != "active" || out.result.CryptoEnvironment != testEnv || out.result.MKVersion != 1 {
			t.Fatalf("result = %+v", out.result)
		}
		if out.result.Created {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("created results = %d, want 1", createdCount)
	}
	assertMKLifecycleCount(t, ctx, pool, testEnv, 1, 1)
	assertMKAuditCount(t, ctx, pool, testEnv, 1, 2)

	var events string
	var distinctIDs int
	if err := pool.QueryRow(ctx, `SELECT string_agg(event_type, ',' ORDER BY event_type),
			count(DISTINCT id)
		FROM mk_audit_event WHERE crypto_environment=$1 AND mk_version=$2`,
		testEnv, 1).Scan(&events, &distinctIDs); err != nil {
		t.Fatal(err)
	}
	if events != "mk_activated,mk_provisioned" || distinctIDs != 2 {
		t.Fatalf("audit events = %s, distinct ids = %d", events, distinctIDs)
	}
}

func assertMKLifecycleCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, environment string, version int64, want int) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mk_lifecycle
		WHERE crypto_environment=$1 AND mk_version=$2`, environment, version).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("mk_lifecycle rows = %d, want %d", count, want)
	}
}

func assertMKAuditCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, environment string, version int64, want int) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mk_audit_event
		WHERE crypto_environment=$1 AND mk_version=$2`, environment, version).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("mk_audit_event rows = %d, want %d", count, want)
	}
}
