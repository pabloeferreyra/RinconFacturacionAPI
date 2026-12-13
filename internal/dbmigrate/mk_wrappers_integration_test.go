package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func testMKWrappersMigration(t *testing.T, conn *pgx.Conn, migrator *migrate.Migrate) {
	t.Helper()
	ctx := context.Background()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, query, args...); err != nil {
			t.Fatalf("execute %s: %v", query, err)
		}
	}
	reject := func(t *testing.T, query, code string) {
		t.Helper()
		_, err := conn.Exec(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("query %s: error = %v, want PostgreSQL code %s", query, err, code)
		}
	}
	if err := migrator.Migrate(1); err != nil {
		t.Fatalf("roll back empty MK migration: %v", err)
	}
	var absent bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('mk_lifecycle') IS NULL
		AND to_regclass('dek_wrapper') IS NULL AND to_regclass('tenant') IS NOT NULL`).Scan(&absent); err != nil || !absent {
		t.Fatalf("rollback preserved preceding migration = %v, error = %v", absent, err)
	}
	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply MK migration: %v", err)
	}

	downSQL, err := migrations.Files.ReadFile("sql/000002_mk_wrappers.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	rejectRollback := func() {
		t.Helper()
		_, err := conn.Exec(ctx, string(downSQL))
		if err == nil || !strings.Contains(err.Error(), "cannot roll back MK lifecycle and wrappers while data exists") {
			t.Fatalf("populated rollback error = %v", err)
		}
		exec("ROLLBACK")
	}

	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 1, 'active', 0), ('prod', 5, 'active', 18446744073709551615),
		       ('test', 1, 'active', 1), ('prod', 6, 'active', 1),
		       ('prod', 4294967295, 'active', 1)`)
	rejectRollback()
	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation, retired_at, destroyed_at, destruction_evidence)
		VALUES ('prod', 2, 'retiring', 1, NULL, NULL, NULL),
		       ('prod', 3, 'retired', 1, now(), NULL, NULL),
		       ('prod', 4, 'destroyed', 1, now(), now(), 'synthetic evidence')`)
	exec(`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ('22222222-2222-4222-8222-222222222222', 2, 'prod'),
		       ('22222222-2222-4222-8222-222222222222', 3, 'prod')`)

	wrapper := func(dek, mk int, env, state, wrapped, nonce string, rowVersion int) string {
		return fmt.Sprintf(`INSERT INTO dek_wrapper
			(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state, row_version)
			VALUES ('22222222-2222-4222-8222-222222222222', %d, %d, '%s', %s, %s, 1, '\x01', decode(repeat('05', 32), 'hex'), '%s', %d)`,
			dek, mk, env, wrapped, nonce, state, rowVersion)
	}
	const ciphertext = "decode(repeat('00', 48), 'hex')"
	const nonce1 = "decode(repeat('01', 12), 'hex')"
	const nonce2 = "decode(repeat('02', 12), 'hex')"
	exec(wrapper(1, 1, "prod", "active", ciphertext, nonce1, 1))
	exec(wrapper(2, 5, "prod", "archived", ciphertext, "decode(repeat('03', 12), 'hex')", 1))
	exec(`INSERT INTO dek_wrapper (credential_id, dek_version, mk_version, crypto_environment,
		wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 4294967295, 'prod',
			decode(repeat('00', 48), 'hex'), decode(repeat('04', 12), 'hex'), 1, '\x01',
			decode(repeat('05', 32), 'hex'), 'archived')`)
	var initialVersion int64
	if err := conn.QueryRow(ctx, "SELECT row_version FROM dek_wrapper WHERE mk_version = 4294967295").Scan(&initialVersion); err != nil || initialVersion != 1 {
		t.Fatalf("default row version = %d, error = %v", initialVersion, err)
	}
	rejectRollback()

	cases := []struct {
		name, query, code string
	}{
		{"missing MK", wrapper(1, 99, "prod", "archived", ciphertext, nonce2, 1), "23503"},
		{"retiring MK", wrapper(1, 2, "prod", "archived", ciphertext, nonce2, 1), "23514"},
		{"retired MK", wrapper(1, 3, "prod", "archived", ciphertext, nonce2, 1), "23514"},
		{"destroyed MK", wrapper(1, 4, "prod", "archived", ciphertext, nonce2, 1), "23514"},
		{"missing DEK", wrapper(99, 5, "prod", "archived", ciphertext, nonce2, 1), "23503"},
		{"wrong DEK environment", wrapper(2, 1, "test", "archived", ciphertext, nonce2, 1), "23503"},
		{"short wrapped DEK", wrapper(1, 5, "prod", "archived", "decode(repeat('00', 47), 'hex')", nonce2, 1), "23514"},
		{"long wrapped DEK", wrapper(1, 5, "prod", "archived", "decode(repeat('00', 49), 'hex')", nonce2, 1), "23514"},
		{"short nonce", wrapper(1, 5, "prod", "archived", ciphertext, "decode(repeat('02', 11), 'hex')", 1), "23514"},
		{"long nonce", wrapper(1, 5, "prod", "archived", ciphertext, "decode(repeat('02', 13), 'hex')", 1), "23514"},
		{"initial row version", wrapper(1, 5, "prod", "archived", ciphertext, nonce2, 2), "23514"},
		{"invalid wrapper state", wrapper(1, 5, "prod", "unknown", ciphertext, nonce2, 1), "23514"},
		{"duplicate logical identity", wrapper(1, 1, "prod", "archived", ciphertext, nonce2, 1), "23505"},
		{"two active wrappers", wrapper(1, 5, "prod", "active", ciphertext, nonce2, 1), "23505"},
		{"purged with material", `UPDATE dek_wrapper SET state = 'purged', purged_at = now(), purge_reason = 'test' WHERE mk_version = 1`, "23514"},
		{"purged without reason", `UPDATE dek_wrapper SET state = 'purged', wrapped_dek = '\x', purged_at = now() WHERE mk_version = 1`, "23514"},
		{"purge fields on active", `UPDATE dek_wrapper SET purged_at = now() WHERE mk_version = 1`, "23514"},
		{"invalid row version", `UPDATE dek_wrapper SET row_version = 0 WHERE mk_version = 1`, "23514"},
		{"invalid context schema", `INSERT INTO dek_wrapper (credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
			VALUES ('22222222-2222-4222-8222-222222222222', 1, 6, 'prod', decode(repeat('00', 48), 'hex'), decode(repeat('02', 12), 'hex'), 256, '\x01', decode(repeat('05', 32), 'hex'), 'archived')`, "23514"},
		{"missing salt", `INSERT INTO dek_wrapper (credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, state)
			VALUES ('22222222-2222-4222-8222-222222222222', 1, 6, 'prod', decode(repeat('00', 48), 'hex'), decode(repeat('02', 12), 'hex'), 1, '\x01', 'archived')`, "23514"},
		{"short salt", `INSERT INTO dek_wrapper (credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
			VALUES ('22222222-2222-4222-8222-222222222222', 1, 6, 'prod', decode(repeat('00', 48), 'hex'), decode(repeat('02', 12), 'hex'), 1, '\x01', decode(repeat('05', 31), 'hex'), 'archived')`, "23514"},
		{"long salt", `INSERT INTO dek_wrapper (credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
			VALUES ('22222222-2222-4222-8222-222222222222', 1, 6, 'prod', decode(repeat('00', 48), 'hex'), decode(repeat('02', 12), 'hex'), 1, '\x01', decode(repeat('05', 33), 'hex'), 'archived')`, "23514"},
		{"change wrapped material", `UPDATE dek_wrapper SET wrapped_dek = decode(repeat('02', 48), 'hex') WHERE mk_version = 1`, "23514"},
		{"change context", `UPDATE dek_wrapper SET ctx_bytes = '\x02' WHERE mk_version = 1`, "23514"},
		{"delete wrapper", `DELETE FROM dek_wrapper WHERE mk_version = 1`, "23514"},
		{"truncate wrapper", `TRUNCATE dek_wrapper`, "0A000"},
		{"truncate wrapper and audit", `TRUNCATE dek_wrapper, mk_audit_event`, "23514"},
		{"delete referenced MK", `DELETE FROM mk_lifecycle WHERE crypto_environment = 'prod' AND mk_version = 1`, "23503"},
		{"delete referenced DEK", `DELETE FROM credential_dek WHERE credential_id = '22222222-2222-4222-8222-222222222222' AND dek_version = 2`, "23503"},
		{"zero MK version", `INSERT INTO mk_lifecycle VALUES ('prod', 0, 'active', 0, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"large MK version", `INSERT INTO mk_lifecycle VALUES ('prod', 4294967296, 'active', 0, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"negative fence", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'active', -1, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"large fence", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'active', 18446744073709551616, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"invalid MK environment", `INSERT INTO mk_lifecycle VALUES ('Prod!', 10, 'active', 0, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"invalid MK state", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'unknown', 0, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"retired without date", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'retired', 0, now(), now(), NULL, NULL, NULL)`, "23514"},
		{"destroyed without date", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'destroyed', 0, now(), now(), now(), NULL, 'test')`, "23514"},
		{"destroyed without evidence", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'destroyed', 0, now(), now(), now(), now(), NULL)`, "23514"},
		{"date on non-destroyed MK", `INSERT INTO mk_lifecycle VALUES ('prod', 10, 'active', 0, now(), now(), NULL, now(), NULL)`, "23514"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { reject(t, tt.query, tt.code) })
	}
	reject(t, `UPDATE dek_wrapper SET salt = decode(repeat('06', 32), 'hex') WHERE mk_version = 1`, "23514")

	exec(wrapper(2, 1, "prod", "archived", ciphertext, nonce2, 1))
	for i, state := range []string{"active", "superseded", "archived", "quarantined"} {
		mk := 20 + i
		exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
			VALUES ('prod', $1, 'active', 1)`, mk)
		exec(wrapper(2, mk, "prod", state, ciphertext, nonce2, 1))
		t.Run("destruction blocked by "+state, func(t *testing.T) {
			reject(t, fmt.Sprintf(`UPDATE mk_lifecycle SET state = 'destroyed', retired_at = now(),
				destroyed_at = now(), destruction_evidence = 'synthetic'
				WHERE crypto_environment = 'prod' AND mk_version = %d`, mk), "23514")
		})
	}
	exec(`UPDATE mk_lifecycle SET state = 'destroyed', retired_at = now(), destroyed_at = now(),
		destruction_evidence = 'synthetic' WHERE crypto_environment = 'test' AND mk_version = 1`)

	exec(`UPDATE dek_wrapper SET state = 'purged', wrapped_dek = '\x',
		purged_at = now(), purge_reason = 'synthetic test' WHERE mk_version = 1`)
	reject(t, `UPDATE dek_wrapper SET nonce = decode(repeat('03', 12), 'hex') WHERE mk_version = 1`, "23514")
	reject(t, `UPDATE dek_wrapper SET state = 'archived', wrapped_dek = decode(repeat('00', 48), 'hex'),
		purged_at = NULL, purge_reason = NULL WHERE mk_version = 1`, "23514")
	reject(t, wrapper(3, 1, "prod", "archived", ciphertext, nonce1, 1), "23505")
	exec(wrapper(1, 5, "prod", "active", ciphertext, nonce2, 1))
	exec(`UPDATE mk_lifecycle SET state = 'retired', retired_at = now()
		WHERE crypto_environment = 'prod' AND mk_version = 5`)
	var historical bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM dek_wrapper w JOIN mk_lifecycle m
		USING (crypto_environment, mk_version) WHERE m.mk_version = 5 AND m.state = 'retired'
		AND w.state = 'active' AND octet_length(w.wrapped_dek) = 48)`).Scan(&historical); err != nil || !historical {
		t.Fatalf("unpurged wrapper retained after retirement = %v, error = %v", historical, err)
	}
	exec(`UPDATE mk_lifecycle SET state = 'retired', retired_at = now()
		WHERE crypto_environment = 'prod' AND mk_version = 1`)
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM dek_wrapper w JOIN mk_lifecycle m
		USING (crypto_environment, mk_version) WHERE m.state = 'retired' AND w.state = 'purged')`).Scan(&historical); err != nil || !historical {
		t.Fatalf("historical retired MK reference = %v, error = %v", historical, err)
	}
	exec(`UPDATE mk_lifecycle SET state = 'destroyed', destroyed_at = now(), destruction_evidence = 'synthetic'
		WHERE crypto_environment = 'prod' AND mk_version = 1`)
	var purgedCount int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM dek_wrapper w JOIN mk_lifecycle m
		USING (crypto_environment, mk_version) WHERE m.crypto_environment = 'prod' AND m.mk_version = 1
		AND m.state = 'destroyed' AND w.state = 'purged'`).Scan(&purgedCount); err != nil || purgedCount != 2 {
		t.Fatalf("historical purged wrappers after destruction = %d, error = %v", purgedCount, err)
	}

	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 11, 'active', 1), ('prod', 12, 'active', 1), ('prod', 13, 'active', 1)`)
	for _, isolation := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `UPDATE mk_lifecycle SET state = 'destroyed', retired_at = now(),
			destroyed_at = now(), destruction_evidence = 'synthetic'
			WHERE crypto_environment = 'prod' AND mk_version = 13`)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "0A000" {
			t.Fatalf("destruction at %s: %v, want unsupported isolation", isolation, err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	testWrapperTransitionRace(t, conn, wrapper(2, 6, "prod", "archived", ciphertext, nonce2, 1), 6, "retiring")
	testWrapperTransitionRace(t, conn, wrapper(2, 12, "prod", "archived", ciphertext, nonce2, 1), 12, "destroyed")
	testDestructionAfterConcurrentInsert(t, conn, wrapper(2, 11, "prod", "archived", ciphertext, nonce2, 1))
}

func testWrapperTransitionRace(t *testing.T, conn *pgx.Conn, insert string, mk int, state string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var schema string
	if err := conn.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	config := conn.Config().Copy()
	config.RuntimeParams["search_path"] = schema
	other, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("could not connect second test session")
	}
	defer other.Close(context.Background())
	var pid int
	if err := other.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `UPDATE mk_lifecycle SET state = $1,
		retired_at = CASE WHEN $1 = 'destroyed' THEN now() END,
		destroyed_at = CASE WHEN $1 = 'destroyed' THEN now() END,
		destruction_evidence = CASE WHEN $1 = 'destroyed' THEN 'synthetic' END
		WHERE crypto_environment = 'prod' AND mk_version = $2`, state, mk); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := other.Exec(ctx, insert)
		result <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		if err := conn.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1)) > 0", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("insert did not wait for MK transition: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("insert did not wait for MK row lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := <-result; !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("insert after %s: %v, want check violation", state, err)
	}
}

func testDestructionAfterConcurrentInsert(t *testing.T, conn *pgx.Conn, insert string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var schema string
	var pid int
	if err := conn.QueryRow(ctx, "SELECT current_schema(), pg_backend_pid()").Scan(&schema, &pid); err != nil {
		t.Fatal(err)
	}
	config := conn.Config().Copy()
	config.RuntimeParams["search_path"] = schema
	other, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("could not connect second test session")
	}
	defer other.Close(context.Background())
	tx, err := other.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, insert); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := conn.Exec(ctx, `UPDATE mk_lifecycle SET state = 'destroyed', retired_at = now(),
			destroyed_at = now(), destruction_evidence = 'synthetic'
			WHERE crypto_environment = 'prod' AND mk_version = 11`)
		result <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		if err := tx.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1)) > 0", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("destruction did not wait for wrapper insertion: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("destruction did not wait for MK row lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := <-result; !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("destruction after insertion: %v, want check violation", err)
	}
	var retained bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mk_lifecycle m JOIN dek_wrapper w
		USING (crypto_environment, mk_version) WHERE m.crypto_environment = 'prod' AND m.mk_version = 11
		AND m.state = 'active' AND w.state = 'archived')`).Scan(&retained); err != nil || !retained {
		t.Fatalf("concurrent wrapper and active MK retained = %v, error = %v", retained, err)
	}
}
