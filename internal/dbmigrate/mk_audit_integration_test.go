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

func TestPostgresMKAuditMigration(t *testing.T) {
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
	schema := fmt.Sprintf("audit_migration_test_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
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
		t.Fatalf("migrate up: %v", err)
	}
	if err := migrator.Migrate(3); err != nil {
		t.Fatalf("rollback empty audit migration: %v", err)
	}
	var absent bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('mk_audit_event') IS NULL
		AND to_regclass('worker_instance') IS NOT NULL`).Scan(&absent); err != nil || !absent {
		t.Fatalf("audit rollback: absent=%v error=%v", absent, err)
	}
	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply audit migration: %v", err)
	}

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, query, args...); err != nil {
			t.Fatalf("execute test statement: %v", err)
		}
	}
	reject := func(t *testing.T, query, code string) {
		t.Helper()
		_, err := conn.Exec(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("statement error = %v, want PostgreSQL code %s", err, code)
		}
	}
	exec(`INSERT INTO tenant (id, cuit) VALUES ('11111111-1111-4111-8111-111111111111', '20123456789')`)
	exec(`INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ('22222222-2222-4222-8222-222222222222', '11111111-1111-4111-8111-111111111111',
		'homologacion', 'prod', 'disabled'),
		('aaaaaaaa-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', 'homologacion', 'prod', 'disabled'),
		('aaaaaaaa-0000-4000-8000-000000000002', '11111111-1111-4111-8111-111111111111', 'homologacion', 'test', 'disabled')`)
	exec(`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ('22222222-2222-4222-8222-222222222222', 1, 'prod'),
		('22222222-2222-4222-8222-222222222222', 2, 'prod'),
		('aaaaaaaa-0000-4000-8000-000000000001', 1, 'prod'),
		('aaaaaaaa-0000-4000-8000-000000000002', 1, 'test')`)
	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 1, 'active', 0), ('prod', 2, 'active', 0), ('test', 1, 'active', 0)`)
	wrapper := func(credential, environment string, dek, mk, nonce int) int64 {
		t.Helper()
		var id int64
		err := conn.QueryRow(ctx, `INSERT INTO dek_wrapper
			(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek, nonce, ctx_schema, ctx_bytes, salt, state)
			VALUES ($1, $2, $3, $4, decode(repeat('00', 48), 'hex'),
			decode(lpad(to_hex($5::integer), 24, '0'), 'hex'), 1, '\x01',
			decode(repeat('05', 32), 'hex'), 'archived') RETURNING id`,
			credential, dek, mk, environment, nonce).Scan(&id)
		if err != nil {
			t.Fatalf("create synthetic wrapper: %v", err)
		}
		return id
	}
	const credential = "22222222-2222-4222-8222-222222222222"
	wrapperID := wrapper(credential, "prod", 1, 1, 1)
	otherCredential := wrapper("aaaaaaaa-0000-4000-8000-000000000001", "prod", 1, 1, 2)
	otherDEK := wrapper(credential, "prod", 2, 1, 3)
	otherMK := wrapper(credential, "prod", 1, 2, 4)
	otherEnvironment := wrapper("aaaaaaaa-0000-4000-8000-000000000002", "test", 1, 1, 5)
	exec(`INSERT INTO worker_instance (id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ('33333333-3333-4333-8333-333333333333', 'worker-1',
		'44444444-4444-4444-8444-444444444444', 'task-1', 'node-1', now())`)
	exec(`INSERT INTO worker_instance (id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ('99999999-9999-4999-8999-999999999999', 'worker-2',
		'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'task-2', 'node-1', now())`)
	exec(`INSERT INTO worker_mk_access (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version, state, granted_at)
		VALUES ('33333333-3333-4333-8333-333333333333', 'worker-1',
		'44444444-4444-4444-8444-444444444444', 'prod', 1, 'active', now())`)
	exec(`INSERT INTO mk_usage_lease (id, crypto_environment, mk_version, operation_id, worker_instance_id,
		worker_id, process_epoch, fence_generation, started_at, heartbeat_at, state)
		VALUES ('88888888-8888-4888-8888-888888888888', 'prod', 1, '66666666-6666-4666-8666-666666666666',
		'33333333-3333-4333-8333-333333333333', 'worker-1',
		'44444444-4444-4444-8444-444444444444', 0, now(), now(), 'open')`)

	event := func(n int, eventType string) string {
		wrapperValue := "NULL"
		if eventType == "dek_wrapped" || eventType == "dek_rewrapped" || eventType == "dek_purged" {
			wrapperValue = fmt.Sprint(wrapperID)
		}
		return fmt.Sprintf(`INSERT INTO mk_audit_event
			(id, event_type, occurred_at, actor_type, actor_id, crypto_environment, mk_version,
			 credential_id, dek_version, worker_instance_id, operation_id, result, evidence_ref, lease_id, dek_wrapper_id)
			VALUES ('%08d-0000-4000-8000-000000000001', '%s', now(), 'operator',
			 '55555555-5555-4555-8555-555555555555', 'prod', 1,
			 '22222222-2222-4222-8222-222222222222', 1, '33333333-3333-4333-8333-333333333333',
			 '66666666-6666-4666-8666-666666666666', 'success', '77777777-7777-4777-8777-777777777777',
			 '88888888-8888-4888-8888-888888888888', %s)`, n, eventType, wrapperValue)
	}
	types := []string{
		"mk_created", "mk_provisioned", "mk_activated", "mk_retirement_started", "mk_retired", "mk_destroyed",
		"dek_generated", "dek_wrapped", "dek_rewrapped", "dek_rotated", "dek_quarantined", "dek_purged",
		"worker_admitted", "worker_access_revoked", "lease_started", "lease_stalled", "lease_resolved",
		"lease_manually_resolved", "worker_termination_evidence", "invoice_authorized",
	}
	for i, eventType := range types {
		exec(event(i+1, eventType))
	}
	exec(strings.Replace(event(30, "mk_created"), "'operator'", "'automated'", 1))
	wrapperEvent := event(31, "dek_wrapped")
	replaceWrapper := func(query string, id string) string {
		return strings.Replace(query, fmt.Sprintf(", %d)", wrapperID), ", "+id+")", 1)
	}
	exec(replaceWrapper(strings.Replace(wrapperEvent, "'success'", "'failure'", 1), "NULL"))
	exec(`INSERT INTO mk_audit_event
		(id, event_type, occurred_at, actor_type, actor_worker_instance_id, crypto_environment,
		 worker_instance_id, result)
		VALUES ('30000000-0000-4000-8000-000000000001', 'worker_admitted', now(), 'worker',
		 '33333333-3333-4333-8333-333333333333', 'prod',
		 '33333333-3333-4333-8333-333333333333', 'success')`)
	failure := `INSERT INTO mk_audit_event (id, event_type, occurred_at, actor_type, actor_id,
		crypto_environment, operation_id, result, attempted_mk_version)
		VALUES ('40000000-0000-4000-8000-000000000001', 'mk_created', now(), 'automated',
		'55555555-5555-4555-8555-555555555555', 'prod', '66666666-6666-4666-8666-666666666666', 'failure', 2)`

	base := event(900, "dek_generated")
	withoutLease := strings.Replace(base, "'88888888-8888-4888-8888-888888888888'", "NULL", 1)
	cases := []struct{ name, query, code string }{
		{"unknown event", event(900, "unknown"), "23514"},
		{"unknown result", strings.Replace(base, "'success'", "'unknown'", 1), "23514"},
		{"unknown actor", strings.Replace(base, "'operator'", "'unknown'", 1), "23514"},
		{"missing actor", strings.Replace(base, "'55555555-5555-4555-8555-555555555555'", "NULL", 1), "23514"},
		{"worker actor without instance", strings.Replace(base, "'operator'", "'worker'", 1), "23514"},
		{"bad environment", strings.Replace(base, "'prod'", "'BAD'", 1), "23514"},
		{"missing MK", strings.Replace(withoutLease, "'prod', 1,", "'prod', 99,", 1), "23503"},
		{"missing credential", strings.Replace(base, "'22222222-2222-4222-8222-222222222222'", "'99999999-9999-4999-8999-999999999999'", 1), "23503"},
		{"credential environment mismatch", strings.Replace(withoutLease, "'prod'", "'test'", 1), "23503"},
		{"missing DEK", strings.Replace(base, "'22222222-2222-4222-8222-222222222222', 1,", "'22222222-2222-4222-8222-222222222222', 99,", 1), "23503"},
		{"DEK without credential", strings.Replace(base, "'22222222-2222-4222-8222-222222222222'", "NULL", 1), "23514"},
		{"missing worker", strings.Replace(withoutLease, "'33333333-3333-4333-8333-333333333333'", "'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'", 1), "23503"},
		{"missing lease", strings.Replace(base, "'88888888-8888-4888-8888-888888888888'", "'99999999-9999-4999-8999-999999999999'", 1), "23503"},
		{"wrong lease operation", strings.Replace(base, "'66666666-6666-4666-8666-666666666666'", "'99999999-9999-4999-8999-999999999999'", 1), "23514"},
		{"missing worker access", strings.Replace(strings.Replace(withoutLease, "'dek_generated'", "'worker_access_revoked'", 1), "'33333333-3333-4333-8333-333333333333'", "'99999999-9999-4999-8999-999999999999'", 1), "23503"},
		{"success missing MK", strings.Replace(event(900, "dek_wrapped"), "'prod', 1,", "'prod', NULL,", 1), "23514"},
		{"success missing operation", strings.Replace(event(900, "lease_started"), "'66666666-6666-4666-8666-666666666666'", "NULL", 1), "23514"},
		{"success missing lease", strings.Replace(event(900, "lease_started"), "'88888888-8888-4888-8888-888888888888'", "NULL", 1), "23514"},
		{"missing target and correlation", strings.Replace(strings.Replace(failure, "'66666666-6666-4666-8666-666666666666'", "NULL", 1), "'failure', 2", "'failure', NULL", 1), "23514"},
		{"attempted target on success", strings.Replace(failure, "'failure'", "'success'", 1), "23514"},
		{"attempted MK outside range", strings.Replace(failure, "'failure', 2", "'failure', 4294967296", 1), "23514"},
		{"conflicting attempted MK", strings.Replace(strings.Replace(failure, "operation_id, result, attempted_mk_version", "operation_id, result, attempted_mk_version, mk_version", 1), "'failure', 2)", "'failure', 2, 1)", 1), "23514"},
		{"nonexistent wrapper", replaceWrapper(event(900, "dek_wrapped"), "99999999"), "23503"},
		{"wrapper of another credential", replaceWrapper(event(900, "dek_wrapped"), fmt.Sprint(otherCredential)), "23514"},
		{"wrapper of another DEK", replaceWrapper(event(900, "dek_wrapped"), fmt.Sprint(otherDEK)), "23514"},
		{"wrapper of another MK", replaceWrapper(event(900, "dek_wrapped"), fmt.Sprint(otherMK)), "23514"},
		{"wrapper of another environment", replaceWrapper(event(900, "dek_wrapped"), fmt.Sprint(otherEnvironment)), "23514"},
		{"event environment differs from wrapper", strings.Replace(strings.Replace(event(900, "dek_wrapped"), "'prod'", "'test'", 1), "'88888888-8888-4888-8888-888888888888'", "NULL", 1), "23514"},
		{"failed event with mismatched wrapper", strings.Replace(replaceWrapper(event(900, "dek_wrapped"), fmt.Sprint(otherMK)), "'success'", "'failure'", 1), "23514"},
		{"wrapped without wrapper", replaceWrapper(event(900, "dek_wrapped"), "NULL"), "23514"},
		{"rewrapped without wrapper", replaceWrapper(event(900, "dek_rewrapped"), "NULL"), "23514"},
		{"purged without wrapper", replaceWrapper(event(900, "dek_purged"), "NULL"), "23514"},
		{"update", `UPDATE mk_audit_event SET result='failure'`, "23514"},
		{"delete", `DELETE FROM mk_audit_event`, "23514"},
		{"truncate", `TRUNCATE mk_audit_event`, "23514"},
		{"truncate with referenced history", `TRUNCATE mk_audit_event, mk_usage_lease, mk_drain_evidence, worker_mk_access, worker_instance`, "0A000"},
		{"delete referenced MK", `DELETE FROM mk_lifecycle WHERE crypto_environment='prod' AND mk_version=1`, "23503"},
		{"delete referenced DEK", `DELETE FROM credential_dek`, "23503"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { reject(t, tt.query, tt.code) })
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE mk_lifecycle SET state='retiring' WHERE crypto_environment='prod' AND mk_version=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, event(50, "mk_retirement_started")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var rolledBack bool
	if err := conn.QueryRow(ctx, `SELECT (SELECT state='active' FROM mk_lifecycle WHERE crypto_environment='prod' AND mk_version=1)
		AND NOT EXISTS (SELECT 1 FROM mk_audit_event WHERE id='00000050-0000-4000-8000-000000000001')`).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatalf("atomic rollback: %v, error: %v", rolledBack, err)
	}
	exec(failure)
	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE mk_lifecycle SET state='retiring' WHERE crypto_environment='prod' AND mk_version=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, event(50, "mk_retirement_started")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE mk_usage_lease SET state='aborted', finished_at=now()
		WHERE id='88888888-8888-4888-8888-888888888888'`)
	exec(`UPDATE worker_instance SET terminated_at=now() WHERE id='33333333-3333-4333-8333-333333333333'`)
	var preserved bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mk_audit_event e
		JOIN mk_lifecycle m USING (crypto_environment, mk_version)
		JOIN worker_instance w ON w.id=e.worker_instance_id
		WHERE e.id='00000050-0000-4000-8000-000000000001' AND m.state='retiring' AND w.terminated_at IS NOT NULL)
		AND EXISTS (SELECT 1 FROM mk_audit_event WHERE id='40000000-0000-4000-8000-000000000001'
			AND result='failure' AND attempted_mk_version=2 AND mk_version IS NULL)`).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("committed and failure events preserved: %v, error: %v", preserved, err)
	}
	downSQL, err := migrations.Files.ReadFile("sql/000004_mk_audit_event.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(downSQL)); err == nil || !strings.Contains(err.Error(), "cannot roll back MK audit events while data exists") {
		t.Fatalf("populated audit rollback error: %v", err)
	}
	exec("ROLLBACK")
	var count int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM mk_audit_event").Scan(&count); err != nil || count != len(types)+5 {
		t.Fatalf("audit events after rejected rollback: count=%d error=%v", count, err)
	}
}
