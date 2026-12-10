package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func TestPostgresCredentialsMigration(t *testing.T) {
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal("could not connect to test PostgreSQL")
	}
	defer conn.Close(ctx)

	schema := fmt.Sprintf("credential_migration_test_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	}()
	if _, err := conn.Exec(ctx, "SET search_path TO "+quotedSchema); err != nil {
		t.Fatal(err)
	}

	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		db.Close()
		t.Fatalf("initialize migration driver: %v", err)
	}
	migrator, err := New(migrations.Files, driver)
	if err != nil {
		driver.Close()
		t.Fatal(err)
	}
	defer func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	}()

	if err := migrator.Up(); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	if err := migrator.Down(); err != nil {
		t.Fatalf("roll back empty schema: %v", err)
	}
	var removed bool
	if err := conn.QueryRow(ctx, "SELECT to_regclass('tenant') IS NULL").Scan(&removed); err != nil || !removed {
		t.Fatalf("tenant table removed = %v, error = %v", removed, err)
	}
	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply migrations: %v", err)
	}

	const tenantID = "11111111-1111-4111-8111-111111111111"
	const credentialID = "22222222-2222-4222-8222-222222222222"
	const otherID = "33333333-3333-4333-8333-333333333333"
	if _, err := conn.Exec(ctx, "INSERT INTO tenant (id, cuit) VALUES ($1, '20123456789')", tenantID); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, step := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state, current_version)
		  VALUES ($1, $2, 'homologacion', 'prod', 'active', 1)`, []any{credentialID, tenantID}},
		{`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		  VALUES ($1, 1, 'prod')`, []any{credentialID}},
		{`INSERT INTO credential_version (credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		  VALUES ($1, 1, 1, decode(repeat('00', 16), 'hex'), decode(repeat('01', 12), 'hex'), 1, '\x01', 'available')`, []any{credentialID}},
	} {
		if _, err := tx.Exec(ctx, step.query, step.args...); err != nil {
			t.Fatalf("create credential in transaction: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit credential and first version: %v", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ($1, $2, 'homologacion', 'prod', 'disabled')`, otherID, tenantID); err != nil {
		t.Fatalf("create second credential in same environment: %v", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1, 2, 1, decode(repeat('00', 16), 'hex'), decode(repeat('02', 12), 'hex'), 1, '\x01', 'available')`, credentialID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "UPDATE fiscal_credential SET current_version = 2 WHERE id = $1", credentialID); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		query string
		code  string
	}{
		{"nil tenant", `INSERT INTO tenant (id, cuit) VALUES ('00000000-0000-0000-0000-000000000000', '21123456789')`, "23514"},
		{"missing cuit", `INSERT INTO tenant (id) VALUES ('44444444-4444-4444-8444-444444444444')`, "23502"},
		{"short cuit", `INSERT INTO tenant (id, cuit) VALUES ('44444444-4444-4444-8444-444444444444', '1234567890')`, "23514"},
		{"long cuit", `INSERT INTO tenant (id, cuit) VALUES ('44444444-4444-4444-8444-444444444444', '123456789012')`, "23514"},
		{"nondigit cuit", `INSERT INTO tenant (id, cuit) VALUES ('44444444-4444-4444-8444-444444444444', '2012345678a')`, "23514"},
		{"duplicate cuit", `INSERT INTO tenant (id, cuit) VALUES ('44444444-4444-4444-8444-444444444444', '20123456789')`, "23505"},
		{"nil credential", `INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
			VALUES ('00000000-0000-0000-0000-000000000000', '11111111-1111-4111-8111-111111111111', 'h', 'prod', 'disabled')`, "23514"},
		{"missing tenant", `INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
			VALUES ('44444444-4444-4444-8444-444444444444', '55555555-5555-4555-8555-555555555555', 'h', 'prod', 'disabled')`, "23503"},
		{"invalid crypto environment", `INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
			VALUES ('44444444-4444-4444-8444-444444444444', '11111111-1111-4111-8111-111111111111', 'h', 'Prod!', 'disabled')`, "23514"},
		{"long crypto environment", `INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
			VALUES ('44444444-4444-4444-8444-444444444444', '11111111-1111-4111-8111-111111111111', 'h', 'abcdefghijklmnopq', 'disabled')`, "23514"},
		{"immutable crypto environment", `UPDATE fiscal_credential SET crypto_environment = 'test' WHERE id = '33333333-3333-4333-8333-333333333333'`, "23514"},
		{"invalid credential state", `UPDATE fiscal_credential SET state = 'unknown' WHERE id = '33333333-3333-4333-8333-333333333333'`, "23514"},
		{"active without version", `UPDATE fiscal_credential SET state = 'active' WHERE id = '33333333-3333-4333-8333-333333333333'`, "23514"},
		{"zero dek version", `INSERT INTO credential_dek VALUES ('22222222-2222-4222-8222-222222222222', 0, 'prod', now())`, "23514"},
		{"large dek version", `INSERT INTO credential_dek VALUES ('22222222-2222-4222-8222-222222222222', 4294967296, 'prod', now())`, "23514"},
		{"wrong dek environment", `INSERT INTO credential_dek VALUES ('22222222-2222-4222-8222-222222222222', 2, 'test', now())`, "23503"},
		{"missing dek credential", `INSERT INTO credential_dek VALUES ('55555555-5555-4555-8555-555555555555', 1, 'prod', now())`, "23503"},
		{"zero content version", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 0, 1, decode(repeat('00', 16), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'available', now(), now())`, "23514"},
		{"large content version", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 4294967296, 1, decode(repeat('00', 16), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'available', now(), now())`, "23514"},
		{"missing dek", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 3, decode(repeat('00', 16), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'available', now(), now())`, "23503"},
		{"short nonce", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 1, decode(repeat('00', 16), 'hex'), decode(repeat('03', 11), 'hex'), 1, '\x01', 'available', now(), now())`, "23514"},
		{"short ciphertext", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 1, decode(repeat('00', 15), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'available', now(), now())`, "23514"},
		{"duplicate nonce", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 1, decode(repeat('00', 16), 'hex'), decode(repeat('01', 12), 'hex'), 1, '\x01', 'available', now(), now())`, "23505"},
		{"invalid version state", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 1, decode(repeat('00', 16), 'hex'), decode(repeat('03', 12), 'hex'), 1, '\x01', 'active', now(), now())`, "23514"},
		{"invalid context schema", `INSERT INTO credential_version VALUES ('22222222-2222-4222-8222-222222222222', 3, 1, decode(repeat('00', 16), 'hex'), decode(repeat('03', 12), 'hex'), 256, '\x01', 'available', now(), now())`, "23514"},
		{"change historical ciphertext", `UPDATE credential_version SET ciphertext = decode(repeat('01', 16), 'hex') WHERE credential_id = '22222222-2222-4222-8222-222222222222' AND version = 1`, "23514"},
		{"delete historical version", `DELETE FROM credential_version WHERE credential_id = '22222222-2222-4222-8222-222222222222' AND version = 1`, "23514"},
		{"delete referenced dek", `DELETE FROM credential_dek WHERE credential_id = '22222222-2222-4222-8222-222222222222' AND dek_version = 1`, "23503"},
		{"delete referenced credential", `DELETE FROM fiscal_credential WHERE id = '22222222-2222-4222-8222-222222222222'`, "23503"},
		{"delete referenced tenant", `DELETE FROM tenant WHERE id = '11111111-1111-4111-8111-111111111111'`, "23503"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := conn.Exec(ctx, tt.query)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != tt.code {
				t.Fatalf("error = %v, want PostgreSQL code %s", err, tt.code)
			}
		})
	}
	if _, err := conn.Exec(ctx, `UPDATE credential_version SET state = 'quarantined', state_changed_at = now()
		WHERE credential_id = $1 AND version = 1`, credentialID); err != nil {
		t.Fatalf("quarantine historical version: %v", err)
	}

	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ($1, 4294967295, 'prod')`, credentialID); err != nil {
		t.Fatalf("maximum dek version: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1, 4294967295, 4294967295, decode(repeat('00', 16), 'hex'),
			decode(repeat('01', 12), 'hex'), 1, '\x01', 'available')`, credentialID); err != nil {
		t.Fatalf("maximum content version and nonce on different DEK: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE fiscal_credential SET current_version = 99 WHERE id = $1", credentialID); err != nil {
		t.Fatalf("deferred foreign key rejected before commit: %v", err)
	}
	err = tx.Commit(ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
		t.Fatalf("commit with nonexistent current version: %v", err)
	}

	downSQL, err := migrations.Files.ReadFile("sql/000001_tenants_credentials.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, string(downSQL))
	if err == nil || !strings.Contains(err.Error(), "cannot roll back tenants and credentials while data exists") {
		t.Fatalf("populated rollback error = %v", err)
	}
	if _, err := conn.Exec(ctx, "ROLLBACK"); err != nil {
		t.Fatalf("end rejected rollback transaction: %v", err)
	}
	var count int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM credential_version").Scan(&count); err != nil || count != 2 {
		t.Fatalf("versions after rejected rollback = %d, error = %v", count, err)
	}

	t.Run("MK and wrappers", func(t *testing.T) {
		testMKWrappersMigration(t, conn, migrator)
	})
}
