package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func TestPostgresWrapperSaltMigration(t *testing.T) {
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("wrapper_salt_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	}()
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}

	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := New(migrations.Files, driver)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	}()

	if err := migrator.Migrate(12); err != nil {
		t.Fatalf("migrate to 12: %v", err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, query, args...); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	mustExec(`INSERT INTO tenant (id, cuit) VALUES ('11111111-1111-4111-8111-111111111111', '20123456789')`)
	mustExec(`INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ('22222222-2222-4222-8222-222222222222',
		'11111111-1111-4111-8111-111111111111', 'sandbox', 'prod', 'disabled')`)
	mustExec(`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 'prod')`)
	mustExec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 1, 'active', 0), ('prod', 2, 'active', 0), ('prod', 3, 'active', 0)`)
	mustExec(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, state)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 1, 'prod',
			decode(repeat('00', 48), 'hex'), decode(repeat('01', 12), 'hex'), 1, '\x01', 'archived')`)

	if err := migrator.Up(); err != nil {
		t.Fatalf("apply salt migration: %v", err)
	}
	var salt []byte
	if err := conn.QueryRow(ctx, `SELECT salt FROM dek_wrapper WHERE mk_version = 1`).Scan(&salt); err != nil {
		t.Fatal(err)
	}
	if salt != nil {
		t.Fatalf("historical salt = %x, want NULL", salt)
	}
	reject := func(query string) {
		t.Helper()
		_, err := conn.Exec(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("error = %v, want check violation", err)
		}
	}
	reject(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, state)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 3, 'prod',
			decode(repeat('00', 48), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'archived')`)
	mustExec(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 2, 'prod',
			decode(repeat('00', 48), 'hex'), decode(repeat('02', 12), 'hex'), 1, '\x01',
			decode(repeat('05', 32), 'hex'), 'archived')`)
	reject(`UPDATE dek_wrapper SET salt = decode(repeat('06', 32), 'hex') WHERE mk_version = 1`)

	if err := migrator.Migrate(12); err != nil {
		t.Fatalf("roll back salt migration: %v", err)
	}
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'dek_wrapper' AND column_name = 'salt')`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("salt column survived rollback")
	}
	var count int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM dek_wrapper`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("wrappers after rollback = %d, error = %v", count, err)
	}
}
