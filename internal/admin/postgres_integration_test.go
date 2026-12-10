package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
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

func TestPostgresAdminSessionTokenValidates(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, sess, token, csrf, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	gotOp, gotSess, err := authSvc.ValidateSession(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if gotOp.ID != op.ID || gotSess.ID != sess.ID {
		t.Fatal("valid session was rejected")
	}
	if !bytesEqual(gotSess.CSRFTokenHash, sess.CSRFTokenHash) {
		t.Fatal("CSRF hash mismatch")
	}
	if !bytesEqual(sha256Hash([]byte(csrf)), sess.CSRFTokenHash) {
		t.Fatal("CSRF token does not validate")
	}
	if _, _, err := authSvc.ValidateSession(ctx, token+"x"); err == nil {
		t.Fatal("modified session token was accepted")
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPostgresAdminFailedLoginPersistsThrottleAndAudit(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err := authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	if err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	var failedCount int
	if err := pool.QueryRow(ctx, `SELECT failed_count FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&failedCount); err != nil || failedCount != 1 {
		t.Fatalf("failed_count = %d, err = %v", failedCount, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_login_failed'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminNonexistentLoginPersistsThrottleAndAudit(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	_, _, _, _, err := authSvc.Login(ctx, "nobody", "WrongPassword123!", "127.0.0.1", "test")
	if err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	var failedCount int
	if err := pool.QueryRow(ctx, `SELECT failed_count FROM operator_login_throttle WHERE key_type='username' AND key_value='nobody'`).Scan(&failedCount); err != nil || failedCount != 1 {
		t.Fatalf("failed_count = %d, err = %v", failedCount, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_login_failed'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminDisabledOperatorLoginPersistsFailure(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	adminOp, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	created, err := opSvc.CreateOperator(ctx, adminOp.ID, "viewer1", "Password123!", "viewer", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := opSvc.SetState(ctx, adminOp.ID, created.ID, false, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err = authSvc.Login(ctx, "viewer1", "Password123!", "127.0.0.1", "test")
	if err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_login_failed' AND reason_code='operator_disabled'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminFifthFailureLocks(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _, _, _, err := authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
		if err != ErrInvalidCredentials {
			t.Fatalf("attempt %d err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	var lockedUntil *time.Time
	if err := pool.QueryRow(ctx, `SELECT locked_until FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&lockedUntil); err != nil || lockedUntil == nil {
		t.Fatalf("locked_until = %v, err = %v", lockedUntil, err)
	}
	_, _, _, _, err := authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	if err != ErrThrottled {
		t.Fatalf("err = %v, want ErrThrottled", err)
	}
}

func TestPostgresAdminLockedAttemptDoesNotExtendLock(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _, _, _, _ = authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	}
	var before time.Time
	if err := pool.QueryRow(ctx, `SELECT locked_until FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, _ = authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	var after time.Time
	if err := pool.QueryRow(ctx, `SELECT locked_until FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !before.Equal(after) {
		t.Fatalf("lock extended: before=%v after=%v", before, after)
	}
}

func TestPostgresAdminThrottleWindowBoundaryResets(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO operator_login_throttle (key_type, key_value, window_started_at, failed_count, updated_at, locked_until)
		VALUES ('username', 'admin', now() - interval '15 minutes', 4, now() - interval '15 minutes', NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM operator_login_throttle WHERE key_type='ip' AND key_value='127.0.0.1'`); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err := authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	if err != ErrInvalidCredentials {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	var failedCount int
	var lockedUntil *time.Time
	if err := pool.QueryRow(ctx, `SELECT failed_count, locked_until FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&failedCount, &lockedUntil); err != nil {
		t.Fatal(err)
	}
	if failedCount != 1 {
		t.Fatalf("failed_count = %d, want 1", failedCount)
	}
	if lockedUntil != nil {
		t.Fatalf("locked_until = %v, want nil", lockedUntil)
	}
}

func mustFirstOperatorID(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `SELECT id::text FROM operator ORDER BY created_at LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPostgresAdminAuditFailureRollsBackThrottle(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION force_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit forced failure'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER force_audit_failure BEFORE INSERT ON operator_audit_event FOR EACH ROW EXECUTE FUNCTION force_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS force_audit_failure ON operator_audit_event`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS force_audit_failure()`)
	}()

	_, _, _, _, err := authSvc.Login(ctx, "admin", "WrongPassword123!", "127.0.0.1", "test")
	if err == nil {
		t.Fatal("expected error when audit insert fails")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_login_throttle WHERE key_type='username' AND key_value='admin'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("throttle rows = %d, err = %v", count, err)
	}
}

func TestPostgresAdminRevokeExistingSession(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _, _, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := authSvc.RevokeSession(ctx, sess.ID, op.ID, "manual_revocation", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var revokedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM operator_session WHERE id=$1::uuid`, sess.ID).Scan(&revokedAt); err != nil || revokedAt == nil {
		t.Fatalf("revoked_at = %v, err = %v", revokedAt, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_session_revoked'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminRevokeMissingSessionReturnsNotFound(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	err = authSvc.RevokeSession(ctx, "00000000-0000-0000-0000-000000000000", op.ID, "manual_revocation", "127.0.0.1", "test")
	if err != ErrNotFound {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_session_revoked'`).Scan(&auditCount); err != nil || auditCount != 0 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminRevokeAlreadyRevokedReturnsNotFound(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _, _, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := authSvc.RevokeSession(ctx, sess.ID, op.ID, "manual_revocation", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	err = authSvc.RevokeSession(ctx, sess.ID, op.ID, "manual_revocation", "127.0.0.1", "test")
	if err != ErrNotFound {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_session_revoked'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminRevokeAuditFailureRollsBack(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _, _, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION force_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit forced failure'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER force_audit_failure BEFORE INSERT ON operator_audit_event FOR EACH ROW EXECUTE FUNCTION force_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS force_audit_failure ON operator_audit_event`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS force_audit_failure()`)
	}()

	err = authSvc.RevokeSession(ctx, sess.ID, op.ID, "manual_revocation", "127.0.0.1", "test")
	if err == nil {
		t.Fatal("expected error when audit insert fails")
	}
	var revokedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM operator_session WHERE id=$1::uuid`, sess.ID).Scan(&revokedAt); err != nil || revokedAt != nil {
		t.Fatalf("revoked_at = %v, err = %v", revokedAt, err)
	}
}

func newLogoutTestServer(t *testing.T, pool *pgxpool.Pool) (*httptest.Server, *AuthService, *OperatorService) {
	t.Helper()
	authSvc := NewAuthService(pool)
	opSvc := NewOperatorService(pool)
	handler := NewHandler(authSvc, opSvc)
	mux := http.NewServeMux()
	RegisterRoutes(mux, handler)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/sessions" && r.Method == http.MethodPost {
			mux.ServeHTTP(w, r)
			return
		}
		authSvc.Middleware(mux).ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts, authSvc, opSvc
}

func TestPostgresAdminLogoutValidSession(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	ts, authSvc, opSvc := newLogoutTestServer(t, pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	op, err := opSvc.GetOperator(ctx, mustFirstOperatorID(t, pool))
	if err != nil {
		t.Fatal(err)
	}
	_, sess, token, csrf, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/admin/sessions/current", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "__Host-rf_admin_session", Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	cookieFound := false
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-rf_admin_session" && c.MaxAge < 0 {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Fatal("expired cookie not set")
	}
	var revokedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM operator_session WHERE id=$1::uuid`, sess.ID).Scan(&revokedAt); err != nil || revokedAt == nil {
		t.Fatalf("revoked_at = %v, err = %v", revokedAt, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_logout'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
	_ = op
}

func TestPostgresAdminLogoutExpiredSession(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	ts, _, opSvc := newLogoutTestServer(t, pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	opID := mustFirstOperatorID(t, pool)
	sessionID, err := newAdminUUID()
	if err != nil {
		t.Fatal(err)
	}
	rawToken := "expired-session-token"
	_, err = pool.Exec(ctx, `INSERT INTO operator_session
		(id, operator_id, token_hash, csrf_token_hash, created_at, last_seen_at, expires_at, idle_expires_at, revoked_at, revoke_reason, client_ip, user_agent)
		VALUES ($1::uuid, $2::uuid, $3, $4, now()-interval '2 hours', now()-interval '2 hours', now()-interval '1 hour', now()-interval '1 hour', NULL, NULL, '127.0.0.1', 'test')`,
		sessionID, opID, hashToken(rawToken), hashToken("csrf"))
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/admin/sessions/current", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "http://example.com")
	req.AddCookie(&http.Cookie{Name: "__Host-rf_admin_session", Value: rawToken})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	cookieFound := false
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-rf_admin_session" && c.MaxAge < 0 {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Fatal("expired cookie not set")
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operator_audit_event WHERE event_type='operator_logout'`).Scan(&auditCount); err != nil || auditCount != 0 {
		t.Fatalf("audit_count = %d, err = %v", auditCount, err)
	}
}

func TestPostgresAdminLogoutInvalidToken(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	ts, _, opSvc := newLogoutTestServer(t, pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/admin/sessions/current", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "http://example.com")
	req.AddCookie(&http.Cookie{Name: "__Host-rf_admin_session", Value: "invalid-token"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	cookieFound := false
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-rf_admin_session" && c.MaxAge < 0 {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Fatal("expired cookie not set")
	}
}

func TestPostgresAdminLogoutInternalError(t *testing.T) {
	ctx, pool, cleanup := setupAdminIntegration(t)
	defer cleanup()

	ts, authSvc, opSvc := newLogoutTestServer(t, pool)
	if err := opSvc.Bootstrap(ctx, "admin", "Password123!"); err != nil {
		t.Fatal(err)
	}
	_, sess, token, csrf, err := authSvc.Login(ctx, "admin", "Password123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION force_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit forced failure'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER force_audit_failure BEFORE INSERT ON operator_audit_event FOR EACH ROW EXECUTE FUNCTION force_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS force_audit_failure ON operator_audit_event`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS force_audit_failure()`)
	}()

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/admin/sessions/current", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "__Host-rf_admin_session", Value: token})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	cookieFound := false
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-rf_admin_session" && c.MaxAge < 0 {
			cookieFound = true
		}
	}
	if !cookieFound {
		t.Fatal("expired cookie not set")
	}
	var revokedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM operator_session WHERE id=$1::uuid`, sess.ID).Scan(&revokedAt); err != nil || revokedAt != nil {
		t.Fatalf("revoked_at = %v, err = %v", revokedAt, err)
	}
}
