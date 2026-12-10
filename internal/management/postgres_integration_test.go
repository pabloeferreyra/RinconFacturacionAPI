package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/auth"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

type requiredVersions []uint16

func (r requiredVersions) ActiveKeyVersions(context.Context) ([]uint16, error) {
	return []uint16(r), nil
}

func setupManagementIntegration(t *testing.T) (context.Context, *pgxpool.Pool, func()) {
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
	schema := fmt.Sprintf("management_test_%d", time.Now().UnixNano())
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
	if _, err := conn.Exec(ctx, `INSERT INTO tenant(id,cuit) VALUES ($1,'20123456789')`, "11111111-1111-4111-8111-111111111111"); err != nil {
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

func testPepperSetForManagement(t *testing.T) *pepper.Set {
	t.Helper()
	dir := t.TempDir()
	pepperHex := "4242424242424242424242424242424242424242424242424242424242424242"
	if err := os.WriteFile(filepath.Join(dir, "rfk_pepper_v1"), []byte(pepperHex), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := pepper.Load(context.Background(), pepper.Options{Dir: dir, ActiveVersion: 1, Required: requiredVersions{1}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func countAudit(t *testing.T, pool *pgxpool.Pool, eventType string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM api_audit_event WHERE event_type=$1`, eventType).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestPostgresManagementLifecycle(t *testing.T) {
	ctx, pool, cleanup := setupManagementIntegration(t)
	defer cleanup()
	peppers := testPepperSetForManagement(t)
	transactor := NewPoolTransactor(pool)
	tenantSvc := NewTenantService(transactor)
	appSvc := NewApplicationService(transactor)
	keySvc := NewAPIKeyService(transactor, peppers)
	actor := Actor{Type: "operator", ID: "44444444-4444-4444-8444-444444444444"}
	tenantID := "11111111-1111-4111-8111-111111111111"

	if err := tenantSvc.DisableTenant(ctx, Actor{Type: "operator", ID: "bad"}, tenantID); err == nil {
		t.Fatal("invalid actor was accepted")
	}

	app, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "app-one"})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	if app.State != "active" {
		t.Fatalf("application state = %s", app.State)
	}
	if countAudit(t, pool, "application_created") != 1 {
		t.Fatalf("application_created audit count = %d", countAudit(t, pool, "application_created"))
	}

	issued, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatalf("issue key: %v", err)
	}
	if issued.Token == "" {
		t.Fatal("issued token is empty")
	}
	if countAudit(t, pool, "api_key_issued") != 1 {
		t.Fatalf("api_key_issued audit count = %d", countAudit(t, pool, "api_key_issued"))
	}

	authenticator := auth.New(auth.NewRepository(pool), peppers, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+issued.Token)
	authenticator.Middleware(next).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("issued token did not authenticate: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	rotated, err := keySvc.RotateKey(ctx, actor, issued.Key.ID, RotateAPIKeyRequest{})
	if err != nil {
		t.Fatalf("rotate key: %v", err)
	}
	if rotated.Token == "" || rotated.Token == issued.Token {
		t.Fatal("rotation did not return a new token")
	}
	var oldState, oldReason string
	var replacedBy *string
	if err := pool.QueryRow(ctx, `SELECT state, revoked_reason, replaced_by_key_id::text FROM api_key WHERE id=$1::uuid`, issued.Key.ID).Scan(&oldState, &oldReason, &replacedBy); err != nil {
		t.Fatal(err)
	}
	if oldState != "revoked" || oldReason != "rotated" || replacedBy == nil || *replacedBy != rotated.Key.ID {
		t.Fatalf("old key after rotation: state=%s reason=%s replaced=%v", oldState, oldReason, replacedBy)
	}
	if countAudit(t, pool, "api_key_issued") != 2 || countAudit(t, pool, "api_key_rotated") != 1 {
		t.Fatalf("rotation audit counts issued=%d rotated=%d", countAudit(t, pool, "api_key_issued"), countAudit(t, pool, "api_key_rotated"))
	}

	if err := keySvc.RevokeKey(ctx, actor, rotated.Key.ID); err != nil {
		t.Fatalf("revoke key: %v", err)
	}
	var revokedState, revokedReason string
	if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, rotated.Key.ID).Scan(&revokedState, &revokedReason); err != nil {
		t.Fatal(err)
	}
	if revokedState != "revoked" || revokedReason != "manual" {
		t.Fatalf("revoked key state=%s reason=%s", revokedState, revokedReason)
	}

	secondKey, err := keySvc.IssueKey(ctx, actor, app.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatalf("issue second key: %v", err)
	}
	if err := appSvc.DisableApplication(ctx, actor, app.ID); err != nil {
		t.Fatalf("disable application: %v", err)
	}
	var appState string
	if err := pool.QueryRow(ctx, `SELECT state FROM application WHERE id=$1::uuid`, app.ID).Scan(&appState); err != nil {
		t.Fatal(err)
	}
	if appState != "disabled" {
		t.Fatalf("application state = %s", appState)
	}
	var secondKeyState, secondKeyReason string
	if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, secondKey.Key.ID).Scan(&secondKeyState, &secondKeyReason); err != nil {
		t.Fatal(err)
	}
	if secondKeyState != "revoked" || secondKeyReason != "application_disabled" {
		t.Fatalf("second key after app disable: state=%s reason=%s", secondKeyState, secondKeyReason)
	}
	if countAudit(t, pool, "application_disabled") != 1 {
		t.Fatalf("application_disabled audit count = %d", countAudit(t, pool, "application_disabled"))
	}

	if err := appSvc.EnableApplication(ctx, actor, app.ID); err != nil {
		t.Fatalf("enable application: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM application WHERE id=$1::uuid`, app.ID).Scan(&appState); err != nil {
		t.Fatal(err)
	}
	if appState != "active" {
		t.Fatalf("application state after enable = %s", appState)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM api_key WHERE id=$1::uuid`, secondKey.Key.ID).Scan(&secondKeyState); err != nil {
		t.Fatal(err)
	}
	if secondKeyState != "revoked" {
		t.Fatalf("key was reactivated after application enable: %s", secondKeyState)
	}

	secondApp, err := appSvc.CreateApplication(ctx, actor, tenantID, CreateApplicationRequest{Name: "app-two"})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	thirdKey, err := keySvc.IssueKey(ctx, actor, secondApp.ID, IssueAPIKeyRequest{})
	if err != nil {
		t.Fatalf("issue third key: %v", err)
	}
	if err := tenantSvc.DisableTenant(ctx, actor, tenantID); err != nil {
		t.Fatalf("disable tenant: %v", err)
	}
	var tenantState string
	if err := pool.QueryRow(ctx, `SELECT state FROM tenant WHERE id=$1::uuid`, tenantID).Scan(&tenantState); err != nil {
		t.Fatal(err)
	}
	if tenantState != "disabled" {
		t.Fatalf("tenant state = %s", tenantState)
	}
	var thirdKeyState, thirdKeyReason string
	if err := pool.QueryRow(ctx, `SELECT state, revoked_reason FROM api_key WHERE id=$1::uuid`, thirdKey.Key.ID).Scan(&thirdKeyState, &thirdKeyReason); err != nil {
		t.Fatal(err)
	}
	if thirdKeyState != "revoked" || thirdKeyReason != "tenant_disabled" {
		t.Fatalf("third key after tenant disable: state=%s reason=%s", thirdKeyState, thirdKeyReason)
	}
	if countAudit(t, pool, "tenant_disabled") != 1 {
		t.Fatalf("tenant_disabled audit count = %d", countAudit(t, pool, "tenant_disabled"))
	}

	if err := tenantSvc.EnableTenant(ctx, actor, tenantID); err != nil {
		t.Fatalf("enable tenant: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM tenant WHERE id=$1::uuid`, tenantID).Scan(&tenantState); err != nil {
		t.Fatal(err)
	}
	if tenantState != "active" {
		t.Fatalf("tenant state after enable = %s", tenantState)
	}

	// No-op does not duplicate success audit.
	before := countAudit(t, pool, "tenant_enabled")
	if err := tenantSvc.EnableTenant(ctx, actor, tenantID); err != nil {
		t.Fatalf("idempotent enable tenant: %v", err)
	}
	if countAudit(t, pool, "tenant_enabled") != before {
		t.Fatalf("idempotent enable duplicated audit")
	}

	// Invalid actor.
	if _, err := appSvc.CreateApplication(ctx, Actor{Type: "client", ID: actor.ID}, tenantID, CreateApplicationRequest{Name: "bad"}); !errors.Is(err, ErrInvalidActor) {
		t.Fatalf("invalid actor error = %v, want %v", err, ErrInvalidActor)
	}
}
