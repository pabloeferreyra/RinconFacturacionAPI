package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupMKLifecycleDB(t *testing.T) (context.Context, *pgxpool.Pool) {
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
	schema := fmt.Sprintf("sync_mk_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE")
		conn.Close(ctx)
	})
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = migrator.Close()
		_ = db.Close()
	})
	if err := migrator.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("apply migrations: %v", err)
	}
	return ctx, pool
}

func insertMKLifecycle(t *testing.T, ctx context.Context, pool *pgxpool.Pool, env string, version int64, state string) {
	t.Helper()
	_, err := pool.Exec(ctx, `INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, $2, $3, 1)`, env, version, state)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLockActiveMKStates(t *testing.T) {
	ctx, pool := setupMKLifecycleDB(t)
	env := "test"
	for _, state := range []string{"active", "retiring", "retired", "destroyed"} {
		version := int64(100 + len(state))
		if state == "destroyed" {
			_, err := pool.Exec(ctx, `INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation, retired_at, destroyed_at, destruction_evidence)
				VALUES ($1, $2, $3, 1, now(), now(), 'evidence')`, env, version, state)
			if err != nil {
				t.Fatal(err)
			}
		} else if state == "retired" || state == "retiring" {
			_, err := pool.Exec(ctx, `INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation, retired_at)
				VALUES ($1, $2, $3, 1, now())`, env, version, state)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			insertMKLifecycle(t, ctx, pool, env, version, state)
		}
		tx, err := lockActiveMK(ctx, pool, env, version)
		if state == "active" {
			if err != nil {
				t.Fatalf("active MK rejected: %v", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		} else {
			if !errors.Is(err, issuance.ErrMKUnavailable) {
				t.Fatalf("state %s: err = %v; want ErrMKUnavailable", state, err)
			}
		}
	}

	// Inexistent MK.
	tx, err := lockActiveMK(ctx, pool, env, 999999)
	if !errors.Is(err, issuance.ErrMKUnavailable) {
		if tx != nil {
			_ = tx.Rollback(ctx)
		}
		t.Fatalf("inexistent MK: err = %v; want ErrMKUnavailable", err)
	}
}

func TestLockActiveMKConcurrentRotation(t *testing.T) {
	ctx, pool := setupMKLifecycleDB(t)
	env := "test"
	version := int64(777)
	insertMKLifecycle(t, ctx, pool, env, version, "active")

	tx, err := lockActiveMK(ctx, pool, env, version)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	result := make(chan error, 1)
	go func() {
		_, err := pool.Exec(ctx, `UPDATE mk_lifecycle SET state='retiring', retired_at=now() WHERE crypto_environment=$1 AND mk_version=$2`, env, version)
		result <- err
	}()

	select {
	case err := <-result:
		t.Fatalf("rotation completed while lock was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("rotation failed after unlock: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rotation did not complete after unlock")
	}

	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM mk_lifecycle WHERE crypto_environment=$1 AND mk_version=$2`, env, version).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "retiring" {
		t.Fatalf("state = %s; want retiring", state)
	}
}
