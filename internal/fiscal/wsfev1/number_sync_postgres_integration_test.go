package wsfev1_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func setupWSSyncIntegration(t *testing.T) (context.Context, *pgxpool.Pool) {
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
	schema := fmt.Sprintf("ws_sync_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(ctx)
	})
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	})
	if err := migrator.Up(); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO tenant (id, cuit) VALUES
		('00000001-0000-4000-8000-000000000001'::uuid, '20123456789')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO application (id, tenant_id, name, state) VALUES
		('00000002-0000-4000-8000-000000000001'::uuid, '00000001-0000-4000-8000-000000000001'::uuid, 'app', 'active')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO fiscal_credential (id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ('00000003-0000-4000-8000-000000000001'::uuid, '00000001-0000-4000-8000-000000000001'::uuid, 'sandbox', 'test', 'active')`)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

func syncIdentity() issuance.NumberSequenceIdentity {
	return issuance.NumberSequenceIdentity{
		IssuerCUIT:      "20123456789",
		ARCAEnvironment: wsaa.ARCAEnvironmentSandbox,
		PosNumber:       1,
		CbteType:        1,
	}
}

func initSyncSequence(t *testing.T, ctx context.Context, pool *pgxpool.Pool, lastAuthorized int64) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = issuance.NewNumberSequenceRepository().Initialize(ctx, tx, syncIdentity(), lastAuthorized)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func arcaResponse(ptoVta, cbteTipo int, nro int64) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">
  <soap:Body>
    <ar:FECompUltimoAutorizadoResponse>
      <ar:FECompUltimoAutorizadoResult>
        <ar:PtoVta>%d</ar:PtoVta>
        <ar:CbteTipo>%d</ar:CbteTipo>
        <ar:CbteNro>%d</ar:CbteNro>
      </ar:FECompUltimoAutorizadoResult>
    </ar:FECompUltimoAutorizadoResponse>
  </soap:Body>
</soap:Envelope>`, ptoVta, cbteTipo, nro)
}

func newSyncClient(t *testing.T, nro int64, timeout time.Duration) (*httptest.Server, *soap.Client) {
	t.Helper()
	identity := syncIdentity()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(arcaResponse(identity.PosNumber, identity.CbteType, nro)))
	}))
	t.Cleanup(server.Close)
	cfg := soap.Config{
		HTTPClient: server.Client(),
		Endpoints:  map[wsaa.ARCAEnvironment]string{wsaa.ARCAEnvironmentSandbox: server.URL},
	}
	if timeout > 0 {
		cfg.TotalTimeout = timeout
	}
	client, err := soap.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

func TestWSFEv1SyncHigher(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	_, client := newSyncClient(t, 9, 0)
	service, err := wsfev1.NewNumberSynchronizationService(pool, client)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if result.PreviousAuthorized != 7 || result.ResultingAuthorized != 9 || !result.Updated {
		t.Fatalf("result = %+v", result)
	}
	var authorized, reserved int64
	err = pool.QueryRow(ctx, `SELECT last_authorized, last_reserved FROM invoice_number_sequence
		WHERE issuer_cuit=$1 AND arca_environment=$2 AND pos_number=$3 AND cbte_type=$4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType).
		Scan(&authorized, &reserved)
	if err != nil {
		t.Fatal(err)
	}
	if authorized != 9 || reserved != 7 {
		t.Fatalf("sequence = %d/%d; want 9/7", authorized, reserved)
	}
}

func TestWSFEv1SyncSame(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	_, client := newSyncClient(t, 7, 0)
	service, _ := wsfev1.NewNumberSynchronizationService(pool, client)
	result, err := service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if result.Updated {
		t.Fatalf("result = %+v; want no update", result)
	}
}

func TestWSFEv1SyncLower(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	_, client := newSyncClient(t, 5, 0)
	service, _ := wsfev1.NewNumberSynchronizationService(pool, client)
	result, err := service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
	if !errors.Is(err, wsfev1.ErrNumberingInconsistent) {
		t.Fatalf("error = %v; want inconsistency", err)
	}
	if !result.Inconsistent {
		t.Fatalf("result = %+v", result)
	}
}

func TestWSFEv1SyncBlockedPending(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	_, err := pool.Exec(ctx, `INSERT INTO invoice_operation
		(id, tenant_id, application_id, fiscal_credential_id, arca_environment, issuer_cuit,
		 idempotency_key, request_hash, request_payload, cbte_type, pos_number, cbte_number,
		 issue_date, state, fence_generation)
		VALUES ('00000004-0000-4000-8000-000000000001'::uuid,
		 '00000001-0000-4000-8000-000000000001'::uuid,
		 '00000002-0000-4000-8000-000000000001'::uuid,
		 '00000003-0000-4000-8000-000000000001'::uuid,
		 'sandbox', '20123456789', 'key', decode('ab', 'hex'), '{}'::jsonb, 1, 1, 1, now(), 'pending', 0)`)
	if err != nil {
		t.Fatal(err)
	}
	_, client := newSyncClient(t, 9, 0)
	service, _ := wsfev1.NewNumberSynchronizationService(pool, client)
	_, err = service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
	if !errors.Is(err, issuance.ErrNumberSequenceBlocked) {
		t.Fatalf("error = %v; want blocked", err)
	}
}

func TestWSFEv1SyncConcurrent(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	_, client := newSyncClient(t, 9, 0)
	service, _ := wsfev1.NewNumberSynchronizationService(pool, client)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, err := service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
			errs[index] = err
		}(i)
	}
	wg.Wait()
	success := 0
	for _, err := range errs {
		if err == nil {
			success++
		} else if !errors.Is(err, wsfev1.ErrNumberingInconsistent) {
			// second may see same; allow no error or inconsistency only if ARCA lower; here ARCA higher so expect success or serialization conflict
		}
	}
	if success == 0 {
		t.Fatalf("no successful sync: %v", errs)
	}
	var authorized int64
	err := pool.QueryRow(ctx, `SELECT last_authorized FROM invoice_number_sequence
		WHERE issuer_cuit=$1 AND arca_environment=$2 AND pos_number=$3 AND cbte_type=$4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType).Scan(&authorized)
	if err != nil {
		t.Fatal(err)
	}
	if authorized != 9 {
		t.Fatalf("authorized = %d; want 9", authorized)
	}
}

func TestWSFEv1SyncRollbackOnError(t *testing.T) {
	ctx, pool := setupWSSyncIntegration(t)
	identity := syncIdentity()
	initSyncSequence(t, ctx, pool, 7)
	// force invalid point of sale in response by using different server
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(arcaResponse(2, identity.CbteType, 9)))
	}))
	t.Cleanup(server.Close)
	client, _ := soap.NewClient(soap.Config{
		HTTPClient: server.Client(),
		Endpoints:  map[wsaa.ARCAEnvironment]string{wsaa.ARCAEnvironmentSandbox: server.URL},
	})
	service, _ := wsfev1.NewNumberSynchronizationService(pool, client)
	_, err := service.Synchronize(ctx, identity, soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT})
	if err == nil {
		t.Fatal("expected error")
	}
	var authorized int64
	err = pool.QueryRow(ctx, `SELECT last_authorized FROM invoice_number_sequence
		WHERE issuer_cuit=$1 AND arca_environment=$2 AND pos_number=$3 AND cbte_type=$4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment), identity.PosNumber, identity.CbteType).Scan(&authorized)
	if err != nil {
		t.Fatal(err)
	}
	if authorized != 7 {
		t.Fatalf("authorized = %d; want 7 (rollback)", authorized)
	}
}
