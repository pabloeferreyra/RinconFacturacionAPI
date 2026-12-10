package admin

import (
	"context"
	"os"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupAdminIntegration(t *testing.T) (context.Context, *pgxpool.Pool, func()) {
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
	schema := "admin_test_" + time.Now().Format("20060102150405.000000000")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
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
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	if err := migrator.Up(); err != nil {
		migrator.Close()
		pool.Close()
		conn.Close(ctx)
		t.Fatal(err)
	}
	cleanup := func() {
		migrator.Close()
		pool.Close()
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	}
	return ctx, pool, cleanup
}

func TestPostgresAdminBootstrapAndLogin(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	opSvc := NewOperatorService(pool)
	authSvc := NewAuthService(pool)

	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, sess, token, csrf, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if op.Username != "admin" || sess.ID == "" || token == "" || csrf == "" {
		t.Fatal("invalid login result")
	}
	// disable last admin must fail
	if err := opSvc.SetState(ctx, op.ID, op.ID, false, "127.0.0.1", "test"); err == nil {
		t.Fatal("expected error disabling last admin")
	}
	// audit append-only
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event`).Scan(&count); err != nil || count < 2 {
		t.Fatalf("audit count = %d err=%v", count, err)
	}
}
