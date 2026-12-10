package management

import (
	"errors"
	"os"
	"testing"
)

func TestPostgresManagementAuditAndRollbackExtra(t *testing.T) {
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx, pool, cleanup := setupManagementIntegration(t)
	defer cleanup()
	peppers := testPepperSetForManagement(t)
	transactor := NewPoolTransactor(pool)
	appSvc := NewApplicationService(transactor)
	keySvc := NewAPIKeyService(transactor, peppers)
	actor := Actor{Type: "operator", ID: "44444444-4444-4444-8444-444444444444"}
	tenantID := "11111111-1111-4111-8111-111111111111"

	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "audit-app"})
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]IssuedAPIKey, 3)
	for i := range keys {
		issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = issued
	}

	beforeRevoked := countAudit(t, pool, "api_key_revoked")
	beforeDisabled := countAudit(t, pool, "application_disabled")
	if err := appSvc.DisableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, pool, "api_key_revoked") != beforeRevoked+3 {
		t.Fatalf("api_key_revoked count = %d, want %d", countAudit(t, pool, "api_key_revoked"), beforeRevoked+3)
	}
	if countAudit(t, pool, "application_disabled") != beforeDisabled+1 {
		t.Fatalf("application_disabled count = %d, want %d", countAudit(t, pool, "application_disabled"), beforeDisabled+1)
	}
	for _, issued := range keys {
		var state, reason string
		if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, issued.Key.ID).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		if state != "revoked" || reason != "application_disabled" {
			t.Fatalf("key %s state=%s reason=%s", issued.Key.ID, state, reason)
		}
	}

	disabledCount := countAudit(t, pool, "application_disabled")
	revokedCount := countAudit(t, pool, "api_key_revoked")
	if err := appSvc.DisableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, pool, "application_disabled") != disabledCount || countAudit(t, pool, "api_key_revoked") != revokedCount {
		t.Fatal("disable no-op duplicated audit events")
	}
	if err := appSvc.EnableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	enabledCount := countAudit(t, pool, "application_enabled")
	if err := appSvc.EnableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, pool, "application_enabled") != enabledCount {
		t.Fatal("enable no-op duplicated audit event")
	}

	app2, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "rollback-app"})
	if err != nil {
		t.Fatal(err)
	}
	issuedKey, err := keySvc.IssueKey(ctx, actor, app2.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE FUNCTION fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced audit failure'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER fail_audit_trigger BEFORE INSERT ON api_audit_event FOR EACH ROW EXECUTE FUNCTION fail_audit()`); err != nil {
		t.Fatal(err)
	}
	disabledBefore := countAudit(t, pool, "application_disabled")
	revokedBefore := countAudit(t, pool, "api_key_revoked")
	err = appSvc.DisableApplication(ctx, actor, app2.ID)
	if !errors.Is(err, ErrAudit) {
		t.Fatalf("rollback error = %v, want ErrAudit", err)
	}
	_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS fail_audit_trigger ON api_audit_event`)
	_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS fail_audit()`)

	var appState, keyState string
	if err := pool.QueryRow(ctx, `SELECT state FROM application WHERE id=$1::uuid`, app2.ID).Scan(&appState); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM api_key WHERE id=$1::uuid`, issuedKey.Key.ID).Scan(&keyState); err != nil {
		t.Fatal(err)
	}
	if appState != "active" || keyState != "active" {
		t.Fatalf("rollback did not restore state: app=%s key=%s", appState, keyState)
	}
	if countAudit(t, pool, "application_disabled") != disabledBefore || countAudit(t, pool, "api_key_revoked") != revokedBefore {
		t.Fatal("rollback left partial audit events")
	}
}

func TestPostgresManagementTenantAuditExtra(t *testing.T) {
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx, pool, cleanup := setupManagementIntegration(t)
	defer cleanup()
	peppers := testPepperSetForManagement(t)
	transactor := NewPoolTransactor(pool)
	appSvc := NewApplicationService(transactor)
	keySvc := NewAPIKeyService(transactor, peppers)
	tenantSvc := NewTenantService(transactor)
	actor := Actor{Type: "operator", ID: "44444444-4444-4444-8444-444444444444"}
	tenantID := "11111111-1111-4111-8111-111111111111"

	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "tenant-audit-app"})
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]IssuedAPIKey, 2)
	for i := range keys {
		issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = issued
	}
	beforeRevoked := countAudit(t, pool, "api_key_revoked")
	beforeDisabled := countAudit(t, pool, "tenant_disabled")
	if err := tenantSvc.DisableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, pool, "api_key_revoked") != beforeRevoked+2 {
		t.Fatalf("api_key_revoked count = %d, want %d", countAudit(t, pool, "api_key_revoked"), beforeRevoked+2)
	}
	if countAudit(t, pool, "tenant_disabled") != beforeDisabled+1 {
		t.Fatalf("tenant_disabled count = %d, want %d", countAudit(t, pool, "tenant_disabled"), beforeDisabled+1)
	}
	for _, issued := range keys {
		var state, reason string
		if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, issued.Key.ID).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		if state != "revoked" || reason != "tenant_disabled" {
			t.Fatalf("key %s state=%s reason=%s", issued.Key.ID, state, reason)
		}
	}
	disabledCount := countAudit(t, pool, "tenant_disabled")
	if err := tenantSvc.DisableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, pool, "tenant_disabled") != disabledCount {
		t.Fatal("tenant disable no-op duplicated event")
	}
}
