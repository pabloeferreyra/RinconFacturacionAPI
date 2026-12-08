package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	migratedb "github.com/golang-migrate/migrate/v4/database"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresAdvisoryLock(t *testing.T) {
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

	schema := fmt.Sprintf("migration_lock_test_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	defer func() {
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	}()
	var databaseName string
	if err := conn.QueryRow(ctx, "SELECT current_database()").Scan(&databaseName); err != nil {
		t.Fatal(err)
	}
	lockID, err := migratedb.GenerateAdvisoryLockId(databaseName, schema, "schema_migrations")
	if err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal("invalid test database URL")
	}
	query := u.Query()
	query.Set("search_path", schema)
	query.Set("application_name", schema)
	u.RawQuery = query.Encode()
	testURL := u.String()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql": &fstest.MapFile{Data: []byte(
			`SELECT 1 / CASE WHEN current_setting('lock_timeout') = '10s'
			AND EXISTS (SELECT 1 FROM pg_locks WHERE pid = pg_backend_pid()
			AND locktype = 'advisory' AND granted) THEN 1 ELSE 0 END;`)},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	if err := Run(ctx, testURL, fsys, logger); err != nil {
		t.Fatalf("apply migration: %v", err)
	}
	config, err := pgx.ParseConfig(testURL)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	config.RuntimeParams["lock_timeout"] = lockTimeout.String()
	config.RuntimeParams["statement_timeout"] = statementTimeout.String()
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{StatementTimeout: statementTimeout})
	if err != nil {
		t.Fatal("could not initialize test migration driver")
	}
	migrator, err := New(fsys, driver)
	if err != nil {
		t.Fatal(err)
	}
	defer migrator.Close()
	var acquired bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&acquired); err != nil || !acquired {
		t.Fatalf("normal execution did not release its advisory lock: acquired=%v err=%v", acquired, err)
	}
	defer conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockID)

	t.Run("up timeout", func(t *testing.T) {
		start := time.Now()
		if err := migrator.Up(); !isAdvisoryLockTimeout(err) {
			t.Fatalf("Up() error = %v, want PostgreSQL advisory lock timeout", err)
		}
		if elapsed := time.Since(start); elapsed < lockTimeout-2*time.Second || elapsed > lockTimeout+10*time.Second {
			t.Fatalf("lock wait took %v; expected approximately %v", elapsed, lockTimeout)
		}
		sourceErr, dbErr := migrator.Close()
		if sourceErr != nil || dbErr != nil {
			t.Fatalf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	})

	for _, cancelDuringWait := range []bool{false, true} {
		name := "timeout"
		if cancelDuringWait {
			name = "cancellation"
		}
		t.Run(name, func(t *testing.T) {
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			result := make(chan error, 1)
			start := time.Now()
			go func() { result <- Run(runCtx, testURL, fsys, logger) }()

			waitDeadline := time.Now().Add(5 * time.Second)
			for {
				var waiting bool
				err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
					WHERE application_name = $1 AND wait_event_type = 'Lock')`, schema).Scan(&waiting)
				if err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				if time.Now().After(waitDeadline) {
					t.Fatal("migration did not start waiting for the PostgreSQL lock")
				}
				time.Sleep(50 * time.Millisecond)
			}
			if cancelDuringWait {
				cancel()
			}
			select {
			case err := <-result:
				if cancelDuringWait {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("Run() error = %v, want context cancellation", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "timed out waiting for the PostgreSQL migration lock") {
					t.Fatalf("Run() error = %v, want sanitized lock timeout", err)
				}
				if elapsed := time.Since(start); elapsed < lockTimeout-2*time.Second || elapsed > lockTimeout+10*time.Second {
					t.Fatalf("lock wait took %v; expected approximately %v", elapsed, lockTimeout)
				}
			case <-time.After(lockTimeout + 10*time.Second):
				t.Fatal("migration did not finish after PostgreSQL lock timeout")
			}
			var sessions int
			if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1", schema).Scan(&sessions); err != nil || sessions != 0 {
				t.Fatalf("migration sessions after error = %d, err=%v", sessions, err)
			}
		})
	}
}
