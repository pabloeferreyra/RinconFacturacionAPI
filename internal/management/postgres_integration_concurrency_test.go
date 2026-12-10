package management

import (
	"os"
	"testing"
)

func TestPostgresManagementConcurrencyIssueVsDisableAppExtra(t *testing.T) {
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
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "race-app"})
	if err != nil {
		t.Fatal(err)
	}
	runBarrier(t, []func() error{
		func() error { _, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{}); return err },
		func() error { return appSvc.DisableApplication(ctx, actor, app.ID) },
	})
	var appState string
	if err := pool.QueryRow(ctx, `SELECT state FROM application WHERE id=$1::uuid`, app.ID).Scan(&appState); err != nil {
		t.Fatal(err)
	}
	if appState != "disabled" {
		t.Fatalf("application state = %s, want disabled", appState)
	}
	var activeCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_key WHERE application_id=$1::uuid AND state='active'`, app.ID).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 0 {
		t.Fatalf("active keys remain after disable: %d", activeCount)
	}
}

func TestPostgresManagementConcurrencyIssueVsDisableTenantExtra(t *testing.T) {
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
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "tenant-race-app"})
	if err != nil {
		t.Fatal(err)
	}
	runBarrier(t, []func() error{
		func() error { _, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{}); return err },
		func() error { return tenantSvc.DisableTenant(ctx, actor, tenantID) },
	})
	var tenantState string
	if err := pool.QueryRow(ctx, `SELECT state FROM tenant WHERE id=$1::uuid`, tenantID).Scan(&tenantState); err != nil {
		t.Fatal(err)
	}
	if tenantState != "disabled" {
		t.Fatalf("tenant state = %s, want disabled", tenantState)
	}
	var activeCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_key WHERE tenant_id=$1::uuid AND state='active'`, tenantID).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 0 {
		t.Fatalf("active keys remain after tenant disable: %d", activeCount)
	}
}

func TestPostgresManagementConcurrencyRotateVsRevokeExtra(t *testing.T) {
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
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "rotate-revoke-app"})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	runBarrier(t, []func() error{
		func() error { _, err := keySvc.RotateKey(ctx, actor, issued.Key.ID, RotateAPIKeyRequest{}); return err },
		func() error { return keySvc.RevokeKey(ctx, actor, issued.Key.ID) },
	})
	var state, reason string
	if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, issued.Key.ID).Scan(&state, &reason); err != nil {
		t.Fatal(err)
	}
	if state != "revoked" {
		t.Fatalf("original key state = %s, want revoked", state)
	}
	var successorCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_key WHERE replaced_by_key_id IS NOT NULL AND id <> $1::uuid`, issued.Key.ID).Scan(&successorCount); err != nil {
		t.Fatal(err)
	}
	if reason == "rotated" {
		if successorCount != 1 {
			t.Fatalf("rotated key has %d successors, want 1", successorCount)
		}
	} else if reason != "manual" {
		t.Fatalf("unexpected revoked reason: %s", reason)
	}
}

func TestPostgresManagementConcurrencyRotateVsDisableAppExtra(t *testing.T) {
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
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "rotate-disable-app"})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	runBarrier(t, []func() error{
		func() error { _, err := keySvc.RotateKey(ctx, actor, issued.Key.ID, RotateAPIKeyRequest{}); return err },
		func() error { return appSvc.DisableApplication(ctx, actor, app.ID) },
	})
	var appState string
	if err := pool.QueryRow(ctx, `SELECT state FROM application WHERE id=$1::uuid`, app.ID).Scan(&appState); err != nil {
		t.Fatal(err)
	}
	if appState != "disabled" {
		t.Fatalf("application state = %s, want disabled", appState)
	}
	var activeCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_key WHERE application_id=$1::uuid AND state='active'`, app.ID).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 0 {
		t.Fatalf("active keys remain after disable: %d", activeCount)
	}
}

func TestPostgresManagementConcurrencyMultiKeyRevokeExtra(t *testing.T) {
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
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "multi-key-app"})
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]IssuedAPIKey, 5)
	for i := range keys {
		issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = issued
	}
	fns := make([]func() error, len(keys))
	for i := range keys {
		id := keys[i].Key.ID
		fns[i] = func() error { return keySvc.RevokeKey(ctx, actor, id) }
	}
	results := runBarrier(t, fns)
	for i, err := range results {
		if err != nil {
			t.Fatalf("revoke key %d failed: %v", i, err)
		}
	}
	for _, issued := range keys {
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM api_key WHERE id=$1::uuid`, issued.Key.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state != "revoked" {
			t.Fatalf("key %s state = %s, want revoked", issued.Key.ID, state)
		}
	}
}

func TestPostgresManagementNoopAllOperations(t *testing.T) {
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx, pool, cleanup := setupManagementIntegration(t)
	defer cleanup()
	peppers := testPepperSetForManagement(t)
	transactor := NewPoolTransactor(pool)
	tenantSvc := NewTenantService(transactor)
	appSvc := NewApplicationService(transactor)
	keySvc := NewAPIKeyService(transactor, peppers)
	actor := Actor{Type: "operator", ID: "44444444-4444-4444-8444-444444444444"}
	tenantID := "11111111-1111-4111-8111-111111111111"
	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "noop-app"})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	_ = keySvc.RevokeKey(ctx, actor, issued.Key.ID)

	beforeAppDisabled := countAudit(t, pool, "application_disabled")
	beforeAppEnabled := countAudit(t, pool, "application_enabled")
	beforeTenantDisabled := countAudit(t, pool, "tenant_disabled")
	beforeTenantEnabled := countAudit(t, pool, "tenant_enabled")
	beforeKeyRevoked := countAudit(t, pool, "api_key_revoked")

	if err := appSvc.DisableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := appSvc.DisableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := appSvc.EnableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := appSvc.EnableApplication(ctx, actor, app.ID); err != nil {
		t.Fatal(err)
	}
	if err := tenantSvc.DisableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if err := tenantSvc.DisableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if err := tenantSvc.EnableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if err := tenantSvc.EnableTenant(ctx, actor, tenantID); err != nil {
		t.Fatal(err)
	}
	if err := keySvc.RevokeKey(ctx, actor, issued.Key.ID); err != nil {
		t.Fatal(err)
	}

	if countAudit(t, pool, "application_disabled") != beforeAppDisabled+1 {
		t.Fatal("application disable audit count unexpected")
	}
	if countAudit(t, pool, "application_enabled") != beforeAppEnabled+1 {
		t.Fatal("application enable audit count unexpected")
	}
	if countAudit(t, pool, "tenant_disabled") != beforeTenantDisabled+1 {
		t.Fatal("tenant disable audit count unexpected")
	}
	if countAudit(t, pool, "tenant_enabled") != beforeTenantEnabled+1 {
		t.Fatal("tenant enable audit count unexpected")
	}
	if countAudit(t, pool, "api_key_revoked") != beforeKeyRevoked {
		t.Fatal("revoked key no-op duplicated audit event")
	}
}
