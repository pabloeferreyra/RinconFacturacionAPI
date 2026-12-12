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

func TestPostgresAPIApplicationsMigration(t *testing.T) {
	url := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal("could not connect to test PostgreSQL")
	}
	defer conn.Close(ctx)
	schema := fmt.Sprintf("api_applications_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	}()
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(url)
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
		if a, b := migrator.Close(); a != nil || b != nil {
			t.Errorf("close migrator: source=%v database=%v", a, b)
		}
	}()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("execute synthetic test query: %v", err)
		}
	}
	reject := func(t *testing.T, q, code string) {
		t.Helper()
		_, err := conn.Exec(ctx, q)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("error = %v, want SQLSTATE %s", err, code)
		}
	}
	check := func(q string) {
		t.Helper()
		var ok bool
		if err := conn.QueryRow(ctx, q).Scan(&ok); err != nil || !ok {
			t.Fatalf("assertion failed: %s: %v", q, err)
		}
	}
	id := func(prefix, n int) string {
		return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, n)
	}
	tenant := func(n int) string {
		return fmt.Sprintf(`INSERT INTO tenant (id,cuit) VALUES ('%s','%011d')`, id(1, n), n)
	}
	app := func(n, owner int, name string) string {
		return fmt.Sprintf(`INSERT INTO application (id,tenant_id,name,state) VALUES ('%s','%s','%s','active')`, id(2, n), id(1, owner), name)
	}
	key := func(n, appID, owner int) string {
		return fmt.Sprintf(`INSERT INTO api_key (id,application_id,tenant_id,key_hash,hash_key_version,key_prefix,state)
			VALUES ('%s','%s','%s',decode(lpad(to_hex(%d),64,'0'),'hex'),1,'Abcd123_', 'active')`,
			id(3, n), id(2, appID), id(1, owner), n)
	}
	event := func(n int, kind, owner, appID, keyID, result, reason string) string {
		return fmt.Sprintf(`INSERT INTO api_audit_event
			(id,event_type,occurred_at,actor_type,actor_id,tenant_id,application_id,api_key_id,result,reason_code)
			VALUES ('%s','%s',now(),'operator','%s',%s,%s,%s,'%s',%s)`, id(4, n), kind, id(5, 1), owner, appID, keyID, result, reason)
	}
	ref := func(prefix, n int) string { return "'" + id(prefix, n) + "'" }
	down, err := migrations.Files.ReadFile("sql/000005_api_applications.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := migrator.Up(); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	if err := migrator.Migrate(4); err != nil {
		t.Fatalf("empty rollback: %v", err)
	}
	check(`SELECT to_regclass('application') IS NULL AND to_regclass('api_key') IS NULL
		AND to_regclass('api_audit_event') IS NULL AND NOT EXISTS
		(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='tenant' AND column_name IN ('state','disabled_at'))
		AND to_regprocedure('check_api_key_insert()') IS NULL AND to_regprocedure('protect_api_key_history()') IS NULL
		AND to_regprocedure('prevent_api_key_delete()') IS NULL AND to_regprocedure('prevent_api_audit_event_change()') IS NULL`)
	if err := migrator.Up(); err != nil {
		t.Fatalf("reapply: %v", err)
	}
	exec(tenant(1))
	check(`SELECT state='active' AND disabled_at IS NULL FROM tenant WHERE id=` + ref(1, 1))
	reject(t, `UPDATE tenant SET state='disabled' WHERE id=`+ref(1, 1), "23514")
	reject(t, `UPDATE tenant SET disabled_at=now() WHERE id=`+ref(1, 1), "23514")
	exec(`UPDATE tenant SET state='disabled',disabled_at=now() WHERE id=` + ref(1, 1))
	if _, err := conn.Exec(ctx, string(down)); err == nil || !strings.Contains(err.Error(), "cannot roll back tenant state while a tenant is disabled or has disabled_at set") {
		t.Fatalf("disabled tenant rollback: %v", err)
	}
	exec("ROLLBACK")
	check(`SELECT state='disabled' AND disabled_at IS NOT NULL AND to_regclass('application') IS NOT NULL
		AND to_regclass('api_key') IS NOT NULL AND to_regclass('api_audit_event') IS NOT NULL FROM tenant WHERE id=` + ref(1, 1))
	exec(`UPDATE tenant SET state='active',disabled_at=NULL WHERE id=` + ref(1, 1))
	exec(tenant(2))
	exec(app(1, 1, "same"))
	exec(app(2, 1, "other"))
	exec(app(3, 2, "same"))
	exec(key(1, 1, 1))
	exec(key(2, 1, 1))
	exec(key(3, 2, 1))
	exec(key(4, 3, 2))
	exec(event(1, "application_created", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"))
	exec(event(2, "tenant_disabled", ref(1, 1), "NULL", "NULL", "success", "NULL"))
	exec(event(3, "tenant_enabled", ref(1, 1), "NULL", "NULL", "success", "NULL"))
	exec(`INSERT INTO api_audit_event (id,event_type,occurred_at,actor_type,result,reason_code,attempted_key_id,attempted_tenant_id)
		VALUES ('` + id(4, 4) + `','api_key_auth_rejected',now(),'client','failure','not_found','` + id(3, 99) + `','` + id(1, 99) + `')`)
	exec(`INSERT INTO api_audit_event (id,event_type,occurred_at,actor_type,result,reason_code,attempted_key_id)
		VALUES ('` + id(4, 5) + `','api_key_auth_rejected',now(),'client','failure','not_found','` + id(3, 99) + `')`)
	exec(`INSERT INTO api_audit_event (id,event_type,occurred_at,actor_type,result,reason_code,attempted_tenant_id)
		VALUES ('` + id(4, 6) + `','api_key_auth_rejected',now(),'client','failure','not_found','` + id(1, 99) + `')`)

	cases := []struct{ name, q, code string }{
		{"application missing tenant", app(9, 9, "missing"), "23503"},
		{"nil application", strings.Replace(app(9, 1, "nil"), id(2, 9), "00000000-0000-0000-0000-000000000000", 1), "23514"},
		{"duplicate name", app(9, 1, "same"), "23505"},
		{"disabled application missing date", strings.Replace(app(9, 1, "bad"), "'active'", "'disabled'", 1), "23514"},
		{"wrong application tenant", key(9, 1, 2), "23503"},
		{"short hash", strings.Replace(key(9, 1, 1), "64,'0'", "62,'0'", 1), "23514"},
		{"long hash", strings.Replace(key(9, 1, 1), "64,'0'", "66,'0'", 1), "23514"},
		{"duplicate hash", strings.Replace(key(9, 1, 1), "to_hex(9)", "to_hex(1)", 1), "23505"},
		{"invalid prefix", strings.Replace(key(9, 1, 1), "Abcd123_", "invalid!", 1), "23514"},
		{"revoked insertion", strings.Replace(key(9, 1, 1), "'active'", "'revoked'", 1), "23514"},
		{"active insertion revoked date", strings.Replace(strings.Replace(key(9, 1, 1), "key_prefix,state)", "key_prefix,state,revoked_at)", 1), "'active')", "'active',now())", 1), "23514"},
		struct{ name, q, code string }{"active with revoked date", `UPDATE api_key SET revoked_at=now() WHERE id=` + ref(3, 1), "23514"},
		struct{ name, q, code string }{"revoked missing date", `UPDATE api_key SET state='revoked',revoked_reason='manual' WHERE id=` + ref(3, 1), "23514"},
		struct{ name, q, code string }{"revoked missing reason", `UPDATE api_key SET state='revoked',revoked_at=now() WHERE id=` + ref(3, 1), "23514"},
		struct{ name, q, code string }{"expiry", strings.Replace(strings.Replace(key(9, 1, 1), "key_prefix,state)", "key_prefix,state,expires_at)", 1), "'active')", "'active',now())", 1), "23514"},
		struct{ name, q, code string }{"audit application tenant", event(90, "application_created", ref(1, 2), ref(2, 1), "NULL", "success", "NULL"), "23503"},
		struct{ name, q, code string }{"audit key application", event(90, "api_key_issued", ref(1, 1), ref(2, 2), ref(3, 1), "success", "NULL"), "23503"},
		struct{ name, q, code string }{"audit key tenant", event(90, "api_key_issued", ref(1, 2), ref(2, 3), ref(3, 1), "success", "NULL"), "23503"},
		struct{ name, q, code string }{"audit missing tenant", event(90, "application_created", "NULL", ref(2, 1), "NULL", "success", "NULL"), "23514"},
		struct{ name, q, code string }{"tenant event application", event(90, "tenant_disabled", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"), "23514"},
		struct{ name, q, code string }{"rejection success", event(90, "api_key_auth_rejected", "NULL", "NULL", "NULL", "success", "'bad'"), "23514"},
		struct{ name, q, code string }{"rejection missing reason", `INSERT INTO api_audit_event (id,event_type,occurred_at,actor_type,result,attempted_key_id)
			VALUES ('` + id(4, 90) + `','api_key_auth_rejected',now(),'client','failure','` + id(3, 99) + `')`, "23514"},
		struct{ name, q, code string }{"rejection missing attempted identity", event(90, "api_key_auth_rejected", "NULL", "NULL", "NULL", "failure", "'not_found'"), "23514"},
		struct{ name, q, code string }{"application missing actor", strings.Replace(event(90, "application_created", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"), ref(5, 1), "NULL", 1), "23514"},
		struct{ name, q, code string }{"tenant missing actor", strings.Replace(event(90, "tenant_disabled", ref(1, 1), "NULL", "NULL", "success", "NULL"), ref(5, 1), "NULL", 1), "23514"},
		struct{ name, q, code string }{"issued missing key", event(90, "api_key_issued", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"), "23514"},
		struct{ name, q, code string }{"delete key", `DELETE FROM api_key`, "23514"},
		struct{ name, q, code string }{"truncate key", `TRUNCATE api_key`, "0A000"},
		struct{ name, q, code string }{"truncate keys and events", `TRUNCATE api_key,api_audit_event`, "23514"},
		struct{ name, q, code string }{"update audit", `UPDATE api_audit_event SET result='failure'`, "23514"},
		struct{ name, q, code string }{"delete audit", `DELETE FROM api_audit_event`, "23514"},
		struct{ name, q, code string }{"truncate audit", `TRUNCATE api_audit_event`, "23514"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) { reject(t, tt.q, tt.code) })
	}
	for _, update := range []string{
		"key_hash=decode(repeat('00',32),'hex')", "key_prefix='87654321'", "application_id=" + ref(2, 2),
		"tenant_id=" + ref(1, 2), "hash_key_version=2", "created_at=created_at-interval '1 second'", "expires_at=now()+interval '1 day'",
	} {
		reject(t, `UPDATE api_key SET `+update+` WHERE id=`+ref(3, 1), "23514")
	}
	reject(t, `UPDATE api_key SET replaced_by_key_id=`+ref(3, 3)+` WHERE id=`+ref(3, 1), "23503")
	reject(t, `UPDATE api_key SET replaced_by_key_id=`+ref(3, 4)+` WHERE id=`+ref(3, 1), "23503")
	reject(t, `UPDATE api_key SET replaced_by_key_id=id WHERE id=`+ref(3, 1), "23514")
	reject(t, `UPDATE api_key SET replaced_by_key_id=`+ref(3, 99)+` WHERE id=`+ref(3, 1), "23503")
	exec(`UPDATE api_key SET last_used_at=now() WHERE id=` + ref(3, 1))
	exec(`UPDATE api_key SET replaced_by_key_id=` + ref(3, 2) + ` WHERE id=` + ref(3, 1))
	reject(t, `UPDATE api_key SET replaced_by_key_id=`+ref(3, 2)+` WHERE id=`+ref(3, 2), "23514")
	exec(key(5, 1, 1))
	reject(t, `UPDATE api_key SET replaced_by_key_id=`+ref(3, 2)+` WHERE id=`+ref(3, 5), "23505")
	exec(`UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='rotated' WHERE id=` + ref(3, 1))
	reject(t, `UPDATE api_key SET updated_at=now() WHERE id=`+ref(3, 1), "23514")
	reject(t, `UPDATE api_key SET state='active',revoked_at=NULL,revoked_reason=NULL WHERE id=`+ref(3, 1), "23514")

	if _, err := conn.Exec(ctx, string(down)); err == nil || !strings.Contains(err.Error(), "cannot roll back applications and API keys while data exists") {
		t.Fatalf("populated rollback: %v", err)
	}
	exec("ROLLBACK")
	check(`SELECT EXISTS(SELECT 1 FROM api_key WHERE id=` + ref(3, 1) + `) AND EXISTS(SELECT 1 FROM api_audit_event)`)
	testSerializedWorkerStatements(t, conn,
		`UPDATE application SET state='disabled',disabled_at=now() WHERE id=`+ref(2, 1), key(90, 1, 1), "23514")
	reject(t, key(91, 1, 1), "23514")
	exec(`UPDATE application SET state='active',disabled_at=NULL WHERE id=` + ref(2, 1))
	testSerializedWorkerStatements(t, conn,
		`UPDATE tenant SET state='disabled',disabled_at=now() WHERE id=`+ref(1, 1), key(92, 1, 1), "23514")
	reject(t, key(93, 1, 1), "23514")
	exec(`UPDATE tenant SET state='active',disabled_at=NULL WHERE id=` + ref(1, 1))

	exec("BEGIN")
	exec(`UPDATE application SET state='disabled',disabled_at=now() WHERE id=` + ref(2, 1))
	exec(`UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='application_disabled'
		WHERE application_id=` + ref(2, 1) + ` AND state='active'`)
	exec(event(10, "application_disabled", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"))
	for _, n := range []int{2, 5} {
		exec(event(10+n, "api_key_revoked", ref(1, 1), ref(2, 1), ref(3, n), "success", "NULL"))
	}
	exec("COMMIT")
	check(`SELECT (SELECT count(*)=2 FROM api_key WHERE application_id=` + ref(2, 1) + ` AND revoked_reason='application_disabled')
		AND (SELECT state='active' FROM api_key WHERE id=` + ref(3, 3) + `)`)
	exec(`UPDATE application SET state='active',disabled_at=NULL WHERE id=` + ref(2, 1))
	exec(event(20, "application_enabled", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"))
	exec(key(6, 1, 1))
	exec("BEGIN")
	exec(`UPDATE tenant SET state='disabled',disabled_at=now() WHERE id=` + ref(1, 1))
	exec(`UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='tenant_disabled'
		WHERE tenant_id=` + ref(1, 1) + ` AND state='active'`)
	exec(event(21, "tenant_disabled", ref(1, 1), "NULL", "NULL", "success", "NULL"))
	exec(event(22, "api_key_revoked", ref(1, 1), ref(2, 1), ref(3, 6), "success", "NULL"))
	exec(event(23, "api_key_revoked", ref(1, 1), ref(2, 2), ref(3, 3), "success", "NULL"))
	exec("COMMIT")
	check(`SELECT (SELECT count(*)=2 FROM api_key WHERE tenant_id=` + ref(1, 1) + ` AND revoked_reason='tenant_disabled')
		AND (SELECT state='active' FROM api_key WHERE id=` + ref(3, 4) + `)`)
	exec(`UPDATE tenant SET state='active',disabled_at=NULL WHERE id=` + ref(1, 1))
	exec(event(24, "tenant_enabled", ref(1, 1), "NULL", "NULL", "success", "NULL"))
	check(`SELECT NOT EXISTS(SELECT 1 FROM api_key WHERE tenant_id=` + ref(1, 1) + ` AND state='active')`)
	exec(key(7, 1, 1))
	exec("BEGIN")
	exec(`UPDATE application SET state='disabled',disabled_at=now() WHERE id=` + ref(2, 1))
	exec(event(25, "application_disabled", ref(1, 1), ref(2, 1), "NULL", "success", "NULL"))
	reject(t, `UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='invalid' WHERE id=`+ref(3, 7), "23514")
	exec("ROLLBACK")
	check(`SELECT (SELECT state='active' FROM application WHERE id=` + ref(2, 1) + `)
		AND (SELECT state='active' FROM api_key WHERE id=` + ref(3, 7) + `)
		AND NOT EXISTS(SELECT 1 FROM api_audit_event WHERE id=` + ref(4, 25) + `)`)
	exec("BEGIN")
	exec(key(8, 1, 1))
	exec(`UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='rotated',replaced_by_key_id=` + ref(3, 8) + ` WHERE id=` + ref(3, 7))
	exec("ROLLBACK")
	check(`SELECT (SELECT state='active' AND replaced_by_key_id IS NULL FROM api_key WHERE id=` + ref(3, 7) + `)
		AND NOT EXISTS(SELECT 1 FROM api_key WHERE id=` + ref(3, 8) + `)`)
	exec("BEGIN")
	exec(key(8, 1, 1))
	exec(`UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='rotated',replaced_by_key_id=` + ref(3, 8) + ` WHERE id=` + ref(3, 7))
	exec(event(26, "api_key_issued", ref(1, 1), ref(2, 1), ref(3, 8), "success", "NULL"))
	exec(event(27, "api_key_rotated", ref(1, 1), ref(2, 1), ref(3, 7), "success", "NULL"))
	exec("COMMIT")
	check(`SELECT (SELECT state='revoked' AND revoked_reason='rotated' AND replaced_by_key_id=` + ref(3, 8) + ` FROM api_key WHERE id=` + ref(3, 7) + `)
		AND (SELECT state='active' FROM api_key WHERE id=` + ref(3, 8) + `)`)
}
