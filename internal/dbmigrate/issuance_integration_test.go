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

func TestPostgresIssuanceMigration(t *testing.T) {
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

	schema := fmt.Sprintf("issuance_migration_test_%d", time.Now().UnixNano())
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
	check := func(query string) {
		t.Helper()
		var ok bool
		if err := conn.QueryRow(ctx, query).Scan(&ok); err != nil || !ok {
			t.Fatalf("assertion failed: %s: %v", query, err)
		}
	}
	version := func() (int64, bool) {
		t.Helper()
		var v int64
		var dirty bool
		if err := conn.QueryRow(ctx, "SELECT version, dirty FROM schema_migrations").Scan(&v, &dirty); err != nil {
			t.Fatal(err)
		}
		return v, dirty
	}
	id := func(prefix, n int) string {
		return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, n)
	}
	hash := func(bytes int) string {
		return strings.Repeat("00", bytes)
	}

	if err := migrator.Up(); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	if v, dirty := version(); v != 11 || dirty {
		t.Fatalf("migration version = %d, dirty=%v; want 11,false", v, dirty)
	}

	if err := migrator.Steps(-5); err != nil {
		t.Fatalf("rollback issuance migrations: %v", err)
	}
	if v, dirty := version(); v != 6 || dirty {
		t.Fatalf("rollback version = %d, dirty=%v; want 6,false", v, dirty)
	}
	check(`SELECT to_regclass('invoice_operation') IS NULL
		AND to_regclass('issuance_attempt') IS NULL
		AND to_regclass('invoice') IS NULL
		AND to_regclass('tenant_id_cuit_key') IS NULL
		AND to_regclass('fiscal_credential_id_tenant_environment_key') IS NULL
		AND to_regclass('mk_usage_lease_operation_fence_key') IS NULL
		AND NOT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'mk_usage_lease'
			  AND column_name = 'operation_fence_generation')
		AND pg_get_functiondef('protect_mk_usage_lease()'::regprocedure) NOT LIKE '%operation_fence_generation%'`)

	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply issuance migrations: %v", err)
	}
	if v, dirty := version(); v != 11 || dirty {
		t.Fatalf("reapply version = %d, dirty=%v; want 11,false", v, dirty)
	}
	check(`SELECT to_regclass('invoice_operation') IS NOT NULL
		AND to_regclass('issuance_attempt') IS NOT NULL
		AND to_regclass('invoice') IS NOT NULL
		AND to_regclass('tenant_id_cuit_key') IS NOT NULL
		AND to_regclass('fiscal_credential_id_tenant_environment_key') IS NOT NULL
		AND to_regclass('mk_usage_lease_operation_fence_key') IS NOT NULL
		AND EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'mk_usage_lease'
			  AND column_name = 'operation_fence_generation')`)

	exec(fmt.Sprintf(`INSERT INTO tenant (id, cuit) VALUES
		('%s', '%011d'), ('%s', '%011d')`,
		id(1, 1), 1, id(1, 2), 2))
	exec(fmt.Sprintf(`INSERT INTO application (id, tenant_id, name, state) VALUES
		('%s', '%s', 'app-one', 'active'),
		('%s', '%s', 'app-two', 'active')`,
		id(2, 1), id(1, 1), id(2, 2), id(1, 2)))
	exec(fmt.Sprintf(`INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state) VALUES
		('%s', '%s', 'sandbox', 'test', 'disabled'),
		('%s', '%s', 'sandbox', 'test', 'disabled'),
		('%s', '%s', 'production', 'test', 'disabled')`,
		id(3, 1), id(1, 1), id(3, 2), id(1, 2), id(3, 3), id(1, 1)))
	exec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ('test', 1, 'active', 0)`)
	exec(fmt.Sprintf(`INSERT INTO worker_instance
		(id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ('%s', 'worker-1', '%s', 'task-1', 'node-1', now())`,
		id(4, 1), id(5, 1)))
	exec(fmt.Sprintf(`INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version, state, granted_at)
		VALUES ('%s', 'worker-1', '%s', 'test', 1, 'active', now())`,
		id(4, 1), id(5, 1)))

	operationSQL := func(n int, tenantID, applicationID, credentialID, environment, key string, pos, cbteType int, issueDate string) string {
		return fmt.Sprintf(`INSERT INTO invoice_operation
			(id, tenant_id, application_id, fiscal_credential_id, arca_environment, idempotency_key,
			 request_hash, request_payload, cbte_type, pos_number, issue_date, state)
			VALUES ('%s', '%s', '%s', '%s', '%s', '%s', decode('%s', 'hex'),
			 '{"amount": 1}', %d, %d, '%s', 'pending')`,
			id(6, n), tenantID, applicationID, credentialID, environment, key, hash(32), cbteType, pos, issueDate)
	}
	operationHashSQL := func(n int, tenantID, applicationID, credentialID, environment, key, requestHash string, pos, cbteType int, issueDate string) string {
		return fmt.Sprintf(`INSERT INTO invoice_operation
			(id, tenant_id, application_id, fiscal_credential_id, arca_environment, idempotency_key,
			 request_hash, request_payload, cbte_type, pos_number, issue_date, state)
			VALUES ('%s', '%s', '%s', '%s', '%s', '%s', decode('%s', 'hex'),
			 '{"amount": 1}', %d, %d, '%s', 'pending')`,
			id(6, n), tenantID, applicationID, credentialID, environment, key, requestHash, cbteType, pos, issueDate)
	}
	operation := func(n int, tenantID, applicationID, credentialID, environment, key string, pos, cbteType int, issueDate string) string {
		exec(operationSQL(n, tenantID, applicationID, credentialID, environment, key, pos, cbteType, issueDate))
		return id(6, n)
	}
	attemptSQL := func(n int, operationID string, number int, kind, status string, finished bool, responseHash string) string {
		finishedAt := "NULL"
		if finished {
			finishedAt = "now()"
		}
		response := "NULL"
		if responseHash != "" {
			response = fmt.Sprintf("decode('%s', 'hex')", responseHash)
		}
		return fmt.Sprintf(`INSERT INTO issuance_attempt
			(id, operation_id, attempt_number, attempt_kind, status, finished_at, response_hash)
			VALUES ('%s', '%s', %d, '%s', '%s', %s, %s)`,
			id(8, n), operationID, number, kind, status, finishedAt, response)
	}
	attempt := func(n int, operationID string, number int, kind, status string, finished bool, responseHash string) string {
		exec(attemptSQL(n, operationID, number, kind, status, finished, responseHash))
		return id(8, n)
	}
	leaseSQL := func(n int, operationID string, operationFence int) string {
		return fmt.Sprintf(`INSERT INTO mk_usage_lease
			(id, crypto_environment, mk_version, operation_id, worker_instance_id, worker_id,
			 process_epoch, fence_generation, started_at, heartbeat_at, state, operation_fence_generation)
			VALUES ('%s', 'test', 1, '%s', '%s', 'worker-1', '%s', 0, now(), now(), 'open', %d)`,
			id(7, n), operationID, id(4, 1), id(5, 1), operationFence)
	}
	lease := func(n int, operationID string, operationFence int) string {
		exec(leaseSQL(n, operationID, operationFence))
		return id(7, n)
	}
	processingSQL := func(operationID, leaseID string, fence int) string {
		return fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'processing', fence_generation = %d, processing_lease_id = '%s',
			    processing_fence_generation = %d, started_processing_at = now()
			WHERE id = '%s'`, fence, leaseID, fence, operationID)
	}
	authorize := func(operationID string) {
		exec(fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'authorized', fence_generation = 1, processing_lease_id = NULL,
			    processing_fence_generation = NULL, started_processing_at = now(), finished_at = now()
			WHERE id = '%s'`, operationID))
	}
	invoiceSQL := func(n int, operationID, attemptID, tenantID, applicationID, credentialID, environment, cuit string, pos, cbteType int, cbteNumber int64, issueDate string) string {
		return fmt.Sprintf(`INSERT INTO invoice
			(id, operation_id, attempt_id, tenant_id, application_id, fiscal_credential_id,
			 arca_environment, issuer_cuit, pos_number, cbte_type, cbte_number, cae,
			 cae_expiration_date, issue_date, total_amount, authorized_snapshot)
			VALUES ('%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', %d, %d, %d,
			 '12345678901234', '2027-01-01', '%s', 123.45, '{"cae": "12345678901234"}')`,
			id(9, n), operationID, attemptID, tenantID, applicationID, credentialID,
			environment, cuit, pos, cbteType, cbteNumber, issueDate)
	}
	invoice := func(n int, operationID, attemptID, tenantID, applicationID, credentialID, environment, cuit string, pos, cbteType int, cbteNumber int64, issueDate string) string {
		exec(invoiceSQL(n, operationID, attemptID, tenantID, applicationID, credentialID, environment, cuit, pos, cbteType, cbteNumber, issueDate))
		return id(9, n)
	}

	tenant1 := id(1, 1)
	app1 := id(2, 1)
	app2 := id(2, 2)
	cred1 := id(3, 1)
	cred2 := id(3, 2)
	cred3 := id(3, 3)
	cuit1 := fmt.Sprintf("%011d", 1)

	t.Run("operation application tenant", func(t *testing.T) {
		reject(t, operationSQL(901, tenant1, app2, cred1, "sandbox", "wrong-app", 1, 1, "2026-01-01"), "23503")
	})
	t.Run("operation credential tenant and environment", func(t *testing.T) {
		reject(t, operationSQL(902, tenant1, app1, cred2, "sandbox", "wrong-cred-tenant", 1, 1, "2026-01-01"), "23503")
		reject(t, operationSQL(903, tenant1, app1, cred3, "sandbox", "wrong-cred-environment", 1, 1, "2026-01-01"), "23503")
	})
	t.Run("sha256 lengths", func(t *testing.T) {
		reject(t, operationHashSQL(904, tenant1, app1, cred1, "sandbox", "short-request-hash", hash(31), 1, 1, "2026-01-01"), "23514")
		reject(t, operationHashSQL(905, tenant1, app1, cred1, "sandbox", "long-request-hash", hash(33), 1, 1, "2026-01-01"), "23514")
		op := operation(1, tenant1, app1, cred1, "sandbox", "valid-request-hash", 1, 1, "2026-01-01")
		reject(t, attemptSQL(904, op, 1, "issuance", "transport_failed", true, hash(31)), "23514")
		reject(t, attemptSQL(905, op, 2, "issuance", "transport_failed", true, hash(33)), "23514")
		attempt(1, op, 3, "issuance", "transport_failed", true, hash(32))
	})

	opProcessing := operation(2, tenant1, app1, cred1, "sandbox", "processing-valid", 1, 1, "2026-01-01")
	leaseProcessing := lease(1, opProcessing, 1)
	t.Run("processing lease and fencing", func(t *testing.T) {
		exec(processingSQL(opProcessing, leaseProcessing, 1))
		check(fmt.Sprintf(`SELECT state = 'processing' AND processing_lease_id = '%s'
			AND processing_fence_generation = fence_generation
			FROM invoice_operation WHERE id = '%s'`, leaseProcessing, opProcessing))

		opNoLease := operation(3, tenant1, app1, cred1, "sandbox", "processing-no-lease", 1, 1, "2026-01-01")
		reject(t, fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'processing', fence_generation = 1, processing_lease_id = NULL,
			    processing_fence_generation = NULL WHERE id = '%s'`, opNoLease), "23514")

		opWrongFence := operation(4, tenant1, app1, cred1, "sandbox", "processing-wrong-fence", 1, 1, "2026-01-01")
		leaseWrongFence := lease(2, opWrongFence, 1)
		reject(t, fmt.Sprintf(`UPDATE invoice_operation
			SET state = 'processing', fence_generation = 2, processing_lease_id = '%s',
			    processing_fence_generation = 1 WHERE id = '%s'`, leaseWrongFence, opWrongFence), "23514")
		reject(t, processingSQL(opWrongFence, leaseWrongFence, 2), "23503")

		opOtherLease := operation(5, tenant1, app1, cred1, "sandbox", "processing-other-lease", 1, 1, "2026-01-01")
		reject(t, processingSQL(opOtherLease, leaseProcessing, 1), "23503")
	})

	t.Run("one active attempt and attempt number", func(t *testing.T) {
		op := operation(6, tenant1, app1, cred1, "sandbox", "active-attempt", 1, 1, "2026-01-01")
		first := attempt(5, op, 1, "issuance", "started", false, "")
		reject(t, attemptSQL(6, op, 2, "issuance", "started", false, ""), "23505")
		exec(fmt.Sprintf(`UPDATE issuance_attempt SET status = 'transport_failed', finished_at = now() WHERE id = '%s'`, first))
		attempt(7, op, 2, "issuance", "started", false, "")

		opNumber := operation(7, tenant1, app1, cred1, "sandbox", "attempt-number", 1, 1, "2026-01-01")
		attempt(8, opNumber, 1, "issuance", "transport_failed", true, "")
		reject(t, attemptSQL(9, opNumber, 1, "issuance", "transport_failed", true, ""), "23505")
	})

	op10 := operation(10, tenant1, app1, cred1, "sandbox", "invoice-10", 1, 1, "2026-01-01")
	attempt10 := attempt(10, op10, 1, "issuance", "arca_authorized", true, hash(32))
	authorize(op10)
	op11 := operation(11, tenant1, app1, cred1, "sandbox", "invoice-11", 1, 1, "2026-01-01")
	attempt11 := attempt(11, op11, 1, "issuance", "arca_authorized", true, hash(32))
	authorize(op11)
	op12 := operation(12, tenant1, app1, cred1, "sandbox", "invoice-12", 1, 1, "2026-01-01")
	attempt12 := attempt(12, op12, 1, "issuance", "arca_rejected", true, hash(32))
	authorize(op12)
	op13 := operation(13, tenant1, app1, cred1, "sandbox", "invoice-13", 1, 1, "2026-01-01")
	attempt13 := attempt(13, op13, 1, "issuance", "arca_authorized", true, hash(32))
	op14 := operation(14, tenant1, app1, cred1, "sandbox", "invoice-14", 1, 1, "2026-01-01")
	attempt14 := attempt(14, op14, 1, "issuance", "arca_authorized", true, hash(32))
	authorize(op14)
	op15 := operation(15, tenant1, app1, cred1, "sandbox", "invoice-15", 1, 1, "2026-01-01")
	attempt15 := attempt(15, op15, 1, "issuance", "arca_authorized", true, hash(32))
	authorize(op15)

	t.Run("invoice operation and attempt", func(t *testing.T) {
		reject(t, invoiceSQL(901, op10, attempt11, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01"), "23503")
		reject(t, invoiceSQL(902, op11, attempt10, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01"), "23503")
	})
	t.Run("invoice authorization", func(t *testing.T) {
		reject(t, invoiceSQL(903, op12, attempt12, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01"), "23514")
		reject(t, invoiceSQL(904, op13, attempt13, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01"), "23514")
	})
	t.Run("invoice operation fiscal fields", func(t *testing.T) {
		reject(t, invoiceSQL(905, op14, attempt14, tenant1, app1, cred1, "sandbox", cuit1, 2, 1, 1, "2026-01-01"), "23503")
		reject(t, invoiceSQL(906, op14, attempt14, tenant1, app1, cred1, "sandbox", cuit1, 1, 2, 1, "2026-01-01"), "23503")
		reject(t, invoiceSQL(907, op14, attempt14, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-02"), "23503")
	})
	t.Run("invoice uniqueness", func(t *testing.T) {
		invoice(900, op10, attempt10, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01")
		reject(t, invoiceSQL(908, op10, attempt10, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 2, "2026-01-01"), "23505")
		reject(t, invoiceSQL(909, op15, attempt15, tenant1, app1, cred1, "sandbox", cuit1, 1, 1, 1, "2026-01-01"), "23505")
	})

	t.Run("lease trigger integrity", func(t *testing.T) {
		reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET fence_generation = 1 WHERE id = '%s'`, leaseProcessing), "23514")
		reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET operation_fence_generation = 2 WHERE id = '%s'`, leaseProcessing), "23514")
		exec(fmt.Sprintf(`UPDATE mk_usage_lease SET heartbeat_at = now() WHERE id = '%s'`, leaseProcessing))
		reject(t, fmt.Sprintf(`UPDATE mk_usage_lease SET state = 'terminated', finished_at = now() WHERE id = '%s'`, leaseProcessing), "23514")
	})
}
