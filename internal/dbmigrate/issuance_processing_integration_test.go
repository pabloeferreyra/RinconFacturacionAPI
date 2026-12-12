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

func processingTestID(prefix, number int) string {
	return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, number)
}

func setupProcessingTest(t *testing.T) (context.Context, *pgx.Conn) {
	t.Helper()
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal("could not connect to test PostgreSQL")
	}

	schema := fmt.Sprintf("issuance_processing_test_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+quotedSchema+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
		conn.Close(context.Background())
	})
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
	t.Cleanup(func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	})
	if err := migrator.Up(); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO tenant (id, cuit) VALUES
		('%s', '00000000001')`, processingTestID(1, 1)))
	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO application (id, tenant_id, name, state) VALUES
		('%s', '%s', 'app-one', 'active')`, processingTestID(2, 1), processingTestID(1, 1)))
	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state) VALUES
		('%s', '%s', 'sandbox', 'prod', 'disabled')`,
		processingTestID(3, 1), processingTestID(1, 1)))
	execProcessing(t, ctx, conn, `INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('prod', 1, 'active', 5), ('prod', 2, 'active', 5)`)
	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO worker_instance
		(id, worker_id, process_epoch, task_id, node_id, started_at) VALUES
		('%s', 'worker-1', '%s', 'task-1', 'node-1', now())`,
		processingTestID(4, 1), processingTestID(5, 1)))
	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version, state, granted_at)
		VALUES ('%s', 'worker-1', '%s', 'prod', 1, 'active', now()),
		       ('%s', 'worker-1', '%s', 'prod', 2, 'active', now())`,
		processingTestID(4, 1), processingTestID(5, 1),
		processingTestID(4, 1), processingTestID(5, 1)))
	return ctx, conn
}

func execProcessing(t *testing.T, ctx context.Context, conn *pgx.Conn, query string, args ...any) {
	t.Helper()
	if _, err := conn.Exec(ctx, query, args...); err != nil {
		t.Fatalf("execute %s: %v", query, err)
	}
}

func insertProcessingOperation(t *testing.T, ctx context.Context, conn *pgx.Conn, number int, key string, fence int) string {
	t.Helper()
	id := processingTestID(6, number)
	execProcessing(t, ctx, conn, fmt.Sprintf(`INSERT INTO invoice_operation
		(id, tenant_id, application_id, fiscal_credential_id, arca_environment,
		 idempotency_key, request_hash, request_payload, cbte_type, pos_number,
		 issue_date, state, fence_generation)
		VALUES ('%s', '%s', '%s', '%s', 'sandbox', '%s',
			decode(repeat('00', 32), 'hex'), '{"amount": 1}', 1, 1,
			'2026-01-01', 'pending', %d)`,
		id, processingTestID(1, 1), processingTestID(2, 1), processingTestID(3, 1), key, fence))
	return id
}

func processingLeaseSQL(id string, mkVersion int, operationID string, operationFence string) string {
	return fmt.Sprintf(`INSERT INTO mk_usage_lease
		(id, crypto_environment, mk_version, operation_id, worker_instance_id,
		 worker_id, process_epoch, fence_generation, started_at, heartbeat_at,
		 state, operation_fence_generation)
		VALUES ('%s', 'prod', %d, '%s', '%s', 'worker-1', '%s', 5, now(), now(),
			'open', %s)`,
		id, mkVersion, operationID, processingTestID(4, 1), processingTestID(5, 1), operationFence)
}

func processingAttemptSQL(id, operationID, leaseID, fence string) string {
	return fmt.Sprintf(`INSERT INTO issuance_attempt
		(id, operation_id, attempt_number, attempt_kind, status,
		 processing_lease_id, operation_fence_generation)
		VALUES ('%s', '%s', 1, 'issuance', 'started', %s, %s)`,
		id, operationID, leaseID, fence)
}

func rejectProcessing(t *testing.T, ctx context.Context, conn *pgx.Conn, query, code string) {
	t.Helper()
	_, err := conn.Exec(ctx, query)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("query %s: error=%v, want %s", query, err, code)
	}
}

func rejectProcessingMessage(t *testing.T, ctx context.Context, conn *pgx.Conn, query, code, message string) {
	t.Helper()
	_, err := conn.Exec(ctx, query)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || !strings.Contains(pgErr.Message, message) {
		t.Fatalf("query %s: error=%v, want %s containing %q", query, err, code, message)
	}
}

func rejectProcessingConstraint(t *testing.T, ctx context.Context, conn *pgx.Conn, query, code, constraint string) {
	t.Helper()
	_, err := conn.Exec(ctx, query)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || pgErr.ConstraintName != constraint {
		t.Fatalf("query %s: error=%v, want %s on %s", query, err, code, constraint)
	}
}

func assertProcessing(t *testing.T, ctx context.Context, conn *pgx.Conn, query string, args ...any) {
	t.Helper()
	var ok bool
	if err := conn.QueryRow(ctx, query, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("assertion failed: %s: %v", query, err)
	}
}

func TestPostgresIssuanceProcessingMigration(t *testing.T) {
	ctx, conn := setupProcessingTest(t)

	assertProcessing(t, ctx, conn, `SELECT version = 11 AND NOT dirty FROM schema_migrations`)
	assertProcessing(t, ctx, conn, `SELECT to_regclass('mk_usage_lease_one_processing_idx') IS NOT NULL
		AND to_regprocedure('enforce_invoice_operation_fence()') IS NOT NULL
		AND EXISTS (SELECT 1 FROM pg_trigger
			WHERE tgname = 'invoice_operation_fence_monotonic' AND NOT tgisinternal
			  AND tgrelid = 'invoice_operation'::regclass)
		AND EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
			  AND column_name = 'processing_lease_id')
		AND EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
			  AND column_name = 'operation_fence_generation')
		AND EXISTS (SELECT 1 FROM information_schema.table_constraints
			WHERE table_schema = current_schema() AND constraint_name = 'issuance_attempt_lease_fk')
		AND EXISTS (SELECT 1 FROM information_schema.table_constraints
			WHERE table_schema = current_schema() AND constraint_name = 'issuance_attempt_lease_fence_check')`)

	operationFence := insertProcessingOperation(t, ctx, conn, 1, "fence-operation", 0)
	leaseFence := processingTestID(7, 1)
	t.Run("fence increment allowed", func(t *testing.T) {
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE invoice_operation
			SET fence_generation = 1 WHERE id = '%s'`, operationFence))
		assertProcessing(t, ctx, conn,
			fmt.Sprintf(`SELECT fence_generation = 1 FROM invoice_operation WHERE id = '%s'`, operationFence))
	})
	t.Run("fence decrease rejected", func(t *testing.T) {
		rejectProcessingMessage(t, ctx, conn, fmt.Sprintf(`UPDATE invoice_operation
			SET fence_generation = 0 WHERE id = '%s'`, operationFence),
			"23514", "cannot decrease")
	})
	t.Run("processing without fence increment rejected", func(t *testing.T) {
		execProcessing(t, ctx, conn, processingLeaseSQL(leaseFence, 1, operationFence, "1"))
		rejectProcessingMessage(t, ctx, conn, fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'processing', processing_lease_id = '%s',
			    processing_fence_generation = 1 WHERE id = '%s'`,
			leaseFence, operationFence), "23514", "requires a new fence generation")
	})

	operationAuthorize := insertProcessingOperation(t, ctx, conn, 2, "authorize-operation", 0)
	leaseAuthorize := processingTestID(7, 2)
	t.Run("processing to authorized keeps fence", func(t *testing.T) {
		execProcessing(t, ctx, conn, processingLeaseSQL(leaseAuthorize, 1, operationAuthorize, "1"))
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'processing', fence_generation = 1,
			    processing_lease_id = '%s', processing_fence_generation = 1,
			    started_processing_at = now() WHERE id = '%s'`,
			leaseAuthorize, operationAuthorize))
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'authorized', processing_lease_id = NULL,
			    processing_fence_generation = NULL, finished_at = now()
			WHERE id = '%s'`, operationAuthorize))
		assertProcessing(t, ctx, conn, fmt.Sprintf(`SELECT state = 'authorized'
			AND fence_generation = 1 AND processing_lease_id IS NULL
			FROM invoice_operation WHERE id = '%s'`, operationAuthorize))
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE mk_usage_lease
			SET state = 'aborted', finished_at = now() WHERE id = '%s'`, leaseAuthorize))
	})

	operationLeases := insertProcessingOperation(t, ctx, conn, 3, "leases-operation", 0)
	firstLease := processingTestID(7, 3)
	execProcessing(t, ctx, conn, processingLeaseSQL(firstLease, 1, operationLeases, "1"))
	t.Run("two active processing leases rejected across MK versions", func(t *testing.T) {
		rejectProcessingConstraint(t, ctx, conn,
			processingLeaseSQL(processingTestID(7, 4), 2, operationLeases, "2"),
			"23505", "mk_usage_lease_one_processing_idx")
	})
	t.Run("stalled lease blocks another active lease", func(t *testing.T) {
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE mk_usage_lease
			SET state = 'stalled', stalled_at = now() WHERE id = '%s'`, firstLease))
		rejectProcessingConstraint(t, ctx, conn,
			processingLeaseSQL(processingTestID(7, 5), 2, operationLeases, "3"),
			"23505", "mk_usage_lease_one_processing_idx")
	})
	t.Run("terminal lease allows a new processing lease", func(t *testing.T) {
		execProcessing(t, ctx, conn, fmt.Sprintf(`UPDATE mk_usage_lease
			SET state = 'aborted', finished_at = now(),
			    resolution_evidence_ref = 'test', resolved_by = 'test'
			WHERE id = '%s' AND state = 'stalled'`, firstLease))
		execProcessing(t, ctx, conn, processingLeaseSQL(processingTestID(7, 6), 2, operationLeases, "4"))
		assertProcessing(t, ctx, conn, fmt.Sprintf(`SELECT state = 'open'
			FROM mk_usage_lease WHERE id = '%s'`, processingTestID(7, 6)))
	})
	t.Run("lease without operation fence ignores the processing index", func(t *testing.T) {
		operationNullFence := insertProcessingOperation(t, ctx, conn, 4, "null-fence-operation", 0)
		execProcessing(t, ctx, conn, processingLeaseSQL(processingTestID(7, 7), 1, operationNullFence, "NULL"))
		execProcessing(t, ctx, conn, processingLeaseSQL(processingTestID(7, 8), 2, operationNullFence, "NULL"))
		assertProcessing(t, ctx, conn, fmt.Sprintf(`SELECT count(*) = 2 FROM mk_usage_lease
			WHERE operation_id = '%s' AND state = 'open'
			  AND operation_fence_generation IS NULL`, operationNullFence))
	})

	operationAttempt := insertProcessingOperation(t, ctx, conn, 5, "attempt-operation", 0)
	leaseAttempt := processingTestID(7, 9)
	execProcessing(t, ctx, conn, processingLeaseSQL(leaseAttempt, 1, operationAttempt, "1"))
	t.Run("attempt with valid lease and fence", func(t *testing.T) {
		execProcessing(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 1), operationAttempt, "'"+leaseAttempt+"'", "1"))
	})
	t.Run("attempt referencing another operation rejected", func(t *testing.T) {
		operationOther := insertProcessingOperation(t, ctx, conn, 6, "attempt-other-operation", 0)
		rejectProcessingConstraint(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 2), operationOther, "'"+leaseAttempt+"'", "1"),
			"23503", "issuance_attempt_lease_fk")
	})
	t.Run("attempt referencing a different fence rejected", func(t *testing.T) {
		operationWrongFence := insertProcessingOperation(t, ctx, conn, 7, "attempt-wrong-fence", 0)
		leaseWrongFence := processingTestID(7, 10)
		execProcessing(t, ctx, conn, processingLeaseSQL(leaseWrongFence, 1, operationWrongFence, "1"))
		rejectProcessingConstraint(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 3), operationWrongFence, "'"+leaseWrongFence+"'", "2"),
			"23503", "issuance_attempt_lease_fk")
	})
	t.Run("attempt with only one provenance field rejected", func(t *testing.T) {
		operationPartial := insertProcessingOperation(t, ctx, conn, 8, "attempt-partial", 0)
		rejectProcessingConstraint(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 4), operationPartial, "'"+leaseAttempt+"'", "NULL"),
			"23514", "issuance_attempt_lease_fence_check")
		rejectProcessingConstraint(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 5), operationPartial, "NULL", "1"),
			"23514", "issuance_attempt_lease_fence_check")
	})
	t.Run("attempt without provenance allowed", func(t *testing.T) {
		operationNoProvenance := insertProcessingOperation(t, ctx, conn, 9, "attempt-null", 0)
		execProcessing(t, ctx, conn, processingAttemptSQL(
			processingTestID(8, 6), operationNoProvenance, "NULL", "NULL"))
		assertProcessing(t, ctx, conn, fmt.Sprintf(`SELECT processing_lease_id IS NULL
			AND operation_fence_generation IS NULL FROM issuance_attempt WHERE id = '%s'`,
			processingTestID(8, 6)))
	})
}

func TestPostgresIssuanceProcessingRollback(t *testing.T) {
	ctx, conn := setupProcessingTest(t)

	downSQL, err := migrations.Files.ReadFile("sql/000011_issuance_processing_fencing.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	upSQL, err := migrations.Files.ReadFile("sql/000011_issuance_processing_fencing.up.sql")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("rollback without attempt provenance", func(t *testing.T) {
		execProcessing(t, ctx, conn, string(downSQL))
		assertProcessing(t, ctx, conn, `SELECT to_regclass('mk_usage_lease_one_processing_idx') IS NULL
			AND to_regprocedure('enforce_invoice_operation_fence()') IS NULL
			AND NOT EXISTS (SELECT 1 FROM pg_trigger
				WHERE tgname = 'invoice_operation_fence_monotonic' AND NOT tgisinternal
				  AND tgrelid = 'invoice_operation'::regclass)
			AND NOT EXISTS (SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
				  AND column_name = 'processing_lease_id')
			AND NOT EXISTS (SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
				  AND column_name = 'operation_fence_generation')
			AND NOT EXISTS (SELECT 1 FROM information_schema.table_constraints
				WHERE table_schema = current_schema() AND constraint_name = 'issuance_attempt_lease_fk')`)
		execProcessing(t, ctx, conn, string(upSQL))
		assertProcessing(t, ctx, conn, `SELECT to_regclass('mk_usage_lease_one_processing_idx') IS NOT NULL
			AND to_regprocedure('enforce_invoice_operation_fence()') IS NOT NULL
			AND EXISTS (SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
				  AND column_name = 'operation_fence_generation')`)
	})

	operation := insertProcessingOperation(t, ctx, conn, 1, "rollback-operation", 0)
	lease := processingTestID(7, 1)
	execProcessing(t, ctx, conn, processingLeaseSQL(lease, 1, operation, "1"))
	execProcessing(t, ctx, conn, processingAttemptSQL(
		processingTestID(8, 1), operation, "'"+lease+"'", "1"))

	t.Run("rollback rejected with attempt provenance", func(t *testing.T) {
		_, err := conn.Exec(ctx, string(downSQL))
		if err == nil || !strings.Contains(err.Error(), "while attempt lease provenance exists") {
			t.Fatalf("rollback error = %v; want attempt lease provenance protection", err)
		}
		execProcessing(t, ctx, conn, "ROLLBACK")
		assertProcessing(t, ctx, conn, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'issuance_attempt'
			  AND column_name = 'processing_lease_id')
			AND to_regclass('mk_usage_lease_one_processing_idx') IS NOT NULL`)
		assertProcessing(t, ctx, conn, `SELECT count(*) = 1 FROM issuance_attempt`)
	})
}
