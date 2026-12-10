package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

func TestPostgresAPIKeyAuthentication(t *testing.T) {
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
	schema := fmt.Sprintf("api_auth_test_%d", time.Now().UnixNano())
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
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal("invalid PostgreSQL test URL")
	}
	config.RuntimeParams["search_path"] = schema
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal("invalid PostgreSQL pool configuration")
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal("could not initialize PostgreSQL pool")
	}
	defer pool.Close()
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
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

	const (
		tenantID  = "11111111-1111-4111-8111-111111111111"
		appID     = "22222222-2222-4222-8222-222222222222"
		keyID     = "33333333-3333-4333-8333-333333333333"
		pepperHex = "4242424242424242424242424242424242424242424242424242424242424242"
	)
	if _, err := conn.Exec(ctx, `INSERT INTO tenant(id,cuit) VALUES ($1,'20123456789')`, tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO application(id,tenant_id,name,state) VALUES ($1,$2,'test','active')`, appID, tenantID); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	token := "rfk_" + strings.ReplaceAll(keyID, "-", "") + "_" + base64.RawURLEncoding.EncodeToString(secret)
	pepperBytes, _ := hex.DecodeString(pepperHex)
	mac := hmac.New(sha256.New, pepperBytes)
	_, _ = mac.Write([]byte(token))
	if _, err := conn.Exec(ctx, `INSERT INTO api_key(id,application_id,tenant_id,key_hash,hash_key_version,key_prefix,state)
		VALUES ($1,$2,$3,$4,1,'Abcd123_','active')`, keyID, appID, tenantID, mac.Sum(nil)); err != nil {
		t.Fatal(err)
	}
	pepperDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pepperDir, "rfk_pepper_v1"), []byte(pepperHex), 0o600); err != nil {
		t.Fatal(err)
	}
	peppers, err := pepper.Load(ctx, pepper.Options{Dir: pepperDir, ActiveVersion: 1, Required: requiredVersions{1}})
	if err != nil {
		t.Fatal(err)
	}
	repo := NewRepository(pool)
	record, err := repo.Lookup(ctx, strings.ReplaceAll(keyID, "-", ""))
	if err != nil || record.ID != keyID || record.State != "active" || record.HashKeyVersion != 1 {
		t.Fatalf("lookup = %+v, error = %v", record, err)
	}
	authenticator := New(repo, peppers, nil)
	now := time.Now().UTC().Truncate(time.Microsecond)
	authenticator.now = func() time.Time { return now }
	identity, status, err := authenticator.authenticate(ctx, token)
	if err != nil || status != 200 || identity.TenantID != tenantID || identity.ApplicationID != appID || identity.APIKeyID != keyID {
		t.Fatalf("valid authentication identity=%+v status=%d error=%v", identity, status, err)
	}
	assertLastUsed := func(want time.Time) {
		t.Helper()
		var got time.Time
		if err := conn.QueryRow(ctx, `SELECT last_used_at FROM api_key WHERE id=$1`, keyID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Equal(want) {
			t.Fatalf("last_used_at=%s, want %s", got, want)
		}
	}
	assertLastUsed(now)
	updated, err := repo.TouchLastUsed(ctx, keyID, now.Add(4*time.Minute))
	if err != nil || updated {
		t.Fatalf("throttled update updated=%v error=%v", updated, err)
	}
	authenticator.touches = newLastUsedCache(100)
	authenticator.now = func() time.Time { return now.Add(4 * time.Minute) }
	if _, status, err := authenticator.authenticate(ctx, token); err != nil || status != 200 {
		t.Fatalf("throttled authentication status=%d error=%v", status, err)
	}
	assertLastUsed(now)
	if !authenticator.touches.ShouldUpdate(keyID, now.Add(4*time.Minute)) {
		t.Fatal("zero-row PostgreSQL update was cached")
	}
	authenticator.now = func() time.Time { return now.Add(5 * time.Minute) }
	if _, status, err := authenticator.authenticate(ctx, token); err != nil || status != 200 {
		t.Fatalf("throttle boundary authentication status=%d error=%v", status, err)
	}
	assertLastUsed(now.Add(5 * time.Minute))

	authenticator.touches = newLastUsedCache(100)
	concurrentAt := now.Add(10 * time.Minute)
	authenticator.now = func() time.Time { return concurrentAt }
	const callers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, status, err := authenticator.authenticate(ctx, token)
			if err != nil {
				errs <- err
			} else if status != 200 {
				errs <- fmt.Errorf("authentication status %d", status)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	assertLastUsed(concurrentAt)

	invalidToken := "rfk_" + strings.ReplaceAll(keyID, "-", "") + "_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	_, status, err = authenticator.authenticate(ctx, invalidToken)
	if err != nil || status != 401 {
		t.Fatalf("invalid HMAC status=%d error=%v", status, err)
	}
	var rejected int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM api_audit_event
		WHERE event_type='api_key_auth_rejected' AND reason_code='key_invalid'
		  AND api_key_id=$1 AND tenant_id=$2 AND application_id=$3`, keyID, tenantID, appID).Scan(&rejected); err != nil || rejected != 1 {
		t.Fatalf("rejection audit count=%d error=%v", rejected, err)
	}
	if _, err := conn.Exec(ctx, `UPDATE api_key SET state='revoked',revoked_at=now(),revoked_reason='manual' WHERE id=$1`, keyID); err != nil {
		t.Fatal(err)
	}
	record, err = repo.Lookup(ctx, strings.ReplaceAll(keyID, "-", ""))
	if err != nil || record.State != "revoked" {
		t.Fatalf("lookup filtered inactive key: record=%+v error=%v", record, err)
	}
	_, status, err = authenticator.authenticate(ctx, token)
	if err != nil || status != 401 {
		t.Fatalf("revoked authentication status=%d error=%v", status, err)
	}
	assertLastUsed(concurrentAt)
}
