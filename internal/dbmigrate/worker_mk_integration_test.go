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

func TestPostgresWorkerMKMigration(t *testing.T) {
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
	schema := fmt.Sprintf("worker_migration_test_%d", time.Now().UnixNano())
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
	if err := migrator.Migrate(2); err != nil {
		t.Fatalf("rollback empty worker migration: %v", err)
	}
	var removed bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('worker_instance') IS NULL
		AND to_regclass('mk_usage_lease') IS NULL AND to_regclass('mk_lifecycle') IS NOT NULL`).Scan(&removed); err != nil || !removed {
		t.Fatalf("worker migration rollback: removed=%v error=%v", removed, err)
	}
	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply worker migration: %v", err)
	}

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
			t.Fatalf("query %s: error=%v, want %s", query, err, code)
		}
	}
	id := func(prefix int, n int) string {
		return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, n)
	}
	worker := func(n int) string {
		return fmt.Sprintf(`INSERT INTO worker_instance (id, worker_id, process_epoch, task_id, node_id, started_at)
			VALUES ('%s', 'worker-%d', '%s', 'task-%d', 'node-%d', now())`, id(1, n), n, id(2, n), n, n)
	}
	access := func(n, mk int, env string) string {
		return fmt.Sprintf(`INSERT INTO worker_mk_access
			(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version, state, granted_at)
			VALUES ('%s', 'worker-%d', '%s', '%s', %d, 'active', now())`, id(1, n), n, id(2, n), env, mk)
	}
	lease := func(n, mk, leaseID, op, generation int) string {
		return fmt.Sprintf(`INSERT INTO mk_usage_lease
			(id, crypto_environment, mk_version, operation_id, worker_instance_id, worker_id, process_epoch,
			 fence_generation, started_at, heartbeat_at, state)
			VALUES ('%s', 'prod', %d, '%s', '%s', 'worker-%d', '%s', %d, now(), now(), 'open')`,
			id(3, leaseID), mk, id(4, op), id(1, n), n, id(2, n), generation)
	}
	evidence := func(n, mk int, kind, task string) string {
		return fmt.Sprintf(`INSERT INTO mk_drain_evidence
			(id, worker_instance_id, worker_id, process_epoch, task_id, node_id, crypto_environment, mk_version,
			 evidence_type, observed_state, exit_code, task_updated_at, observed_at, recorded_by, evidence_ref, details)
			VALUES ('%s', '%s', 'worker-%d', '%s', '%s', 'node-%d', 'prod', %d,
			 '%s', 'failed', 1, now(), now(), 'test', 'synthetic',
			 '{"process_stopped_evidence":"synthetic","no_live_replacement_evidence":"synthetic"}')`,
			id(5, n), id(1, n), n, id(2, n), task, n, mk, kind)
	}
	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 1, 'active', 5), ('prod', 2, 'active', 5),
		       ('prod', 3, 'retiring', 5), ('test', 1, 'active', 5),
		       ('prod', 5, 'active', 5), ('prod', 6, 'active', 5), ('prod', 7, 'active', 5),
		       ('prod', 10, 'active', 5)`)
	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation,
		retired_at, destroyed_at, destruction_evidence)
		VALUES ('prod', 8, 'retired', 5, now(), NULL, NULL),
		       ('prod', 9, 'destroyed', 5, now(), now(), 'synthetic')`)
	for n := 1; n <= 6; n++ {
		exec(worker(n))
	}
	exec(access(1, 1, "prod"))
	exec(access(1, 2, "prod"))
	exec(access(2, 1, "prod"))
	exec(access(2, 2, "prod"))
	exec(access(3, 5, "prod"))
	exec(access(3, 6, "prod"))
	exec(access(3, 8, "prod"))
	exec(access(3, 9, "prod"))
	exec(access(4, 7, "prod"))
	exec(access(5, 1, "prod"))
	exec(access(5, 2, "prod"))
	exec(access(6, 10, "prod"))
	exec(lease(1, 1, 1, 1, 5))
	exec(lease(2, 1, 2, 2, 5))
	testSerializedWorkerStatements(t, conn, lease(1, 1, 40, 40, 5), lease(2, 1, 41, 40, 5), "23505")
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 40)))
	graceful := fmt.Sprintf(`INSERT INTO mk_drain_evidence
		(id, worker_instance_id, worker_id, process_epoch, task_id, node_id, crypto_environment, mk_version,
		 evidence_type, observed_state, observed_at, recorded_by, evidence_ref, details)
		VALUES ('%s', '%s', 'worker-1', '%s', 'task-1', 'node-1', 'prod', 1,
			'graceful_shutdown', 'terminated', now(), 'test', 'synthetic', '{"leases":"finished"}')`, id(5, 1), id(1, 1), id(2, 1))

	cases := []struct{ name, query, code string }{
		{"missing worker", access(9, 1, "prod"), "23503"},
		{"missing MK", access(1, 99, "prod"), "23503"},
		{"wrong epoch", strings.Replace(access(1, 1, "test"), id(2, 1), id(2, 2), 1), "23503"},
		{"retiring MK", lease(1, 3, 10, 10, 5), "23514"},
		{"retired MK", lease(3, 8, 10, 10, 5), "23514"},
		{"destroyed MK", lease(3, 9, 10, 10, 5), "23514"},
		{"wrong environment access", strings.Replace(lease(1, 1, 10, 10, 5), "'prod'", "'test'", 1), "23503"},
		{"missing worker access", lease(3, 2, 10, 10, 5), "23503"},
		{"missing lease MK", lease(1, 99, 10, 10, 5), "23503"},
		{"wrong lease epoch", strings.Replace(lease(1, 1, 10, 10, 5), id(2, 1), id(2, 2), 1), "23503"},
		{"wrong fence", lease(1, 1, 10, 10, 4), "23514"},
		{"duplicate open attempt", lease(1, 1, 10, 1, 5), "23505"},
		{"duplicate open attempt from another worker", lease(2, 1, 10, 1, 5), "23505"},
		{"worker identity", fmt.Sprintf(`UPDATE worker_instance SET task_id='different' WHERE id='%s'`, id(1, 1)), "23514"},
		{"access identity", fmt.Sprintf(`UPDATE worker_mk_access SET mk_version=2 WHERE worker_instance_id='%s' AND mk_version=1`, id(1, 1)), "23514"},
		{"lease identity", fmt.Sprintf(`UPDATE mk_usage_lease SET fence_generation=6 WHERE id='%s'`, id(3, 1)), "23514"},
		{"terminate worker with open lease", fmt.Sprintf(`UPDATE worker_instance SET terminated_at=now() WHERE id='%s'`, id(1, 1)), "23514"},
		{"terminated without evidence", fmt.Sprintf(`UPDATE mk_usage_lease SET state='terminated', finished_at=now() WHERE id='%s'`, id(3, 1)), "23514"},
		{"graceful without termination", graceful, "23514"},
		{"wrong task evidence", evidence(2, 1, "task_failed", "task-1"), "23503"},
		{"wrong epoch evidence", strings.Replace(evidence(2, 1, "task_failed", "task-2"), id(2, 2), id(2, 1), 1), "23503"},
		{"failed without required evidence", strings.Replace(evidence(2, 1, "task_failed", "task-2"),
			`"no_live_replacement_evidence":"synthetic"`, `"other":"synthetic"`, 1), "23514"},
		{"invalid lease state", fmt.Sprintf(`UPDATE mk_usage_lease SET state='invalid' WHERE id='%s'`, id(3, 1)), "23514"},
		{"delete worker", `DELETE FROM worker_instance`, "23514"},
		{"truncate worker", `TRUNCATE worker_instance`, "0A000"},
		{"delete access", `DELETE FROM worker_mk_access`, "23514"},
		{"truncate access", `TRUNCATE worker_mk_access`, "0A000"},
		{"delete lease", `DELETE FROM mk_usage_lease`, "23514"},
		{"truncate lease", `TRUNCATE mk_usage_lease`, "0A000"},
		{"truncate all history", `TRUNCATE mk_usage_lease, mk_drain_evidence, worker_mk_access, worker_instance, mk_audit_event`, "0A000"},
		{"delete evidence", `DELETE FROM mk_drain_evidence`, "23514"},
		{"delete MK", `DELETE FROM mk_lifecycle WHERE crypto_environment='prod' AND mk_version=1`, "23503"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { reject(t, tt.query, tt.code) })
	}
	exec(access(1, 1, "test"))
	exec(strings.Replace(lease(1, 1, 30, 1, 5), "'prod'", "'test'", 1))
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 30)))
	exec(fmt.Sprintf(`UPDATE worker_mk_access SET state='revoked', revoked_at=now()
		WHERE worker_instance_id='%s' AND mk_version=2`, id(1, 2)))
	reject(t, lease(2, 2, 12, 12, 5), "23514")
	reject(t, fmt.Sprintf(`UPDATE worker_mk_access SET state='active', revoked_at=NULL
		WHERE worker_instance_id='%s' AND mk_version=2`, id(1, 2)), "23514")
	exec(evidence(2, 1, "task_failed", "task-2"))
	reject(t, `UPDATE mk_drain_evidence SET task_id='different'`, "23514")
	reject(t, `TRUNCATE mk_drain_evidence`, "0A000")
	reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET state='terminated', finished_at=now(),
		termination_evidence_id='%s' WHERE id='%s'`, id(5, 2), id(3, 1)), "23503")
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='stalled', stalled_at=now() WHERE id='%s'`, id(3, 2)))
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='terminated', finished_at=now(),
		resolution_evidence_ref='synthetic', resolved_by='operator',
		termination_evidence_id='%s' WHERE id='%s'`, id(5, 2), id(3, 2)))
	exec(lease(1, 1, 31, 2, 5))
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 31)))
	reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET state='open', finished_at=NULL,
		termination_evidence_id=NULL WHERE id='%s'`, id(3, 2)), "23514")
	exec(fmt.Sprintf(`UPDATE worker_instance SET terminated_at=now() WHERE id='%s'`, id(1, 2)))
	reject(t, lease(2, 1, 11, 11, 5), "23514")

	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='stalled', stalled_at=now() WHERE id='%s'`, id(3, 1)))
	reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET state='open', stalled_at=NULL WHERE id='%s'`, id(3, 1)), "23514")
	reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET heartbeat_at=now() WHERE id='%s'`, id(3, 1)), "23514")
	reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 1)), "23514")
	reject(t, lease(5, 1, 4, 1, 5), "23505")
	exec(lease(1, 2, 3, 1, 5))
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 3)))
	exec(fmt.Sprintf(`UPDATE worker_instance SET terminated_at=now() WHERE id='%s'`, id(1, 1)))
	reject(t, graceful, "23514")
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now(),
		resolution_evidence_ref='synthetic', resolved_by='operator' WHERE id='%s'`, id(3, 1)))
	exec(lease(5, 1, 4, 1, 5))
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='aborted', finished_at=now() WHERE id='%s'`, id(3, 4)))
	exec(graceful)
	reject(t, evidence(1, 2, "task_failed", "task-1"), "23505")

	exec(lease(5, 2, 5, 5, 5))
	exec(fmt.Sprintf(`INSERT INTO mk_drain_evidence
		(id, worker_instance_id, worker_id, process_epoch, task_id, node_id, crypto_environment, mk_version,
		 evidence_type, observed_state, exit_code, task_updated_at, observed_at, recorded_by, evidence_ref, details)
		VALUES ('%s', '%s', 'worker-5', '%s', 'task-5', 'node-5', 'prod', 1,
			'task_complete', 'complete', 0, now(), now(), 'test', 'synthetic', '{"task":"complete"}')`, id(5, 5), id(1, 5), id(2, 5)))
	reject(t, lease(5, 1, 13, 13, 5), "23514")
	exec(fmt.Sprintf(`UPDATE mk_usage_lease SET state='terminated', finished_at=now(),
		termination_evidence_id='%s' WHERE id='%s'`, id(5, 5), id(3, 5)))
	exec(fmt.Sprintf(`UPDATE worker_instance SET terminated_at=now() WHERE id='%s'`, id(1, 5)))

	downSQL, err := migrations.Files.ReadFile("sql/000003_worker_mk_access.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, string(downSQL))
	if err == nil || !strings.Contains(err.Error(), "cannot roll back worker MK access while data exists") {
		t.Fatalf("populated rollback error: %v", err)
	}
	exec("ROLLBACK")

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, lease(4, 7, 25, 25, 5))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "0A000" {
		t.Fatalf("admission outside READ COMMITTED: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	retire := func(mk int) string {
		return fmt.Sprintf(`UPDATE mk_lifecycle SET state='retiring', fence_generation=6
			WHERE crypto_environment='prod' AND mk_version=%d`, mk)
	}
	testSerializedWorkerStatements(t, conn, retire(5), lease(3, 5, 20, 20, 5), "23514")
	testSerializedWorkerStatements(t, conn, lease(3, 6, 21, 21, 5), retire(6), "")
	testSerializedWorkerStatements(t, conn, lease(4, 7, 24, 24, 5),
		fmt.Sprintf(`UPDATE worker_instance SET terminated_at=now() WHERE id='%s'`, id(1, 4)), "23514")
	testSerializedWorkerStatements(t, conn, evidence(6, 10, "task_failed", "task-6"), lease(6, 10, 26, 26, 5), "23514")
	reject(t, lease(3, 5, 22, 22, 5), "23514")
	reject(t, lease(3, 6, 23, 23, 5), "23514")
}

func testSerializedWorkerStatements(t *testing.T, conn *pgx.Conn, first, second, wantCode string) {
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
	if _, err := tx.Exec(ctx, first); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := other.Exec(ctx, second)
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
			t.Fatalf("concurrent statement did not wait: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("concurrent statement did not acquire the expected wait")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	err = <-result
	if wantCode != "" {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
			t.Fatalf("concurrent statement: %v, want %s", err, wantCode)
		}
	} else if err != nil {
		t.Fatalf("concurrent statement: %v", err)
	}
}
