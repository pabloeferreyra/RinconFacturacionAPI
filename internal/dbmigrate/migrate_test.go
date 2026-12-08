package dbmigrate

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratedb "github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

type fakeDatabase struct {
	mu       sync.Mutex
	locked   bool
	version  int
	dirty    bool
	started  chan struct{}
	release  chan struct{}
	runOnce  sync.Once
	runError error
}

func (d *fakeDatabase) Open(string) (migratedb.Driver, error) { return d, nil }
func (d *fakeDatabase) Close() error                          { return nil }
func (d *fakeDatabase) Drop() error                           { return nil }

func (d *fakeDatabase) Lock() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.locked {
		return migratedb.ErrLocked
	}
	d.locked = true
	return nil
}

func (d *fakeDatabase) Unlock() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.locked {
		return migratedb.ErrNotLocked
	}
	d.locked = false
	return nil
}

func (d *fakeDatabase) Run(migration io.Reader) error {
	if _, err := io.ReadAll(migration); err != nil {
		return err
	}
	d.mu.Lock()
	locked := d.locked
	d.mu.Unlock()
	if !locked {
		return errors.New("migration ran without database lock")
	}
	if d.started != nil {
		d.runOnce.Do(func() { close(d.started) })
	}
	if d.release != nil {
		<-d.release
	}
	return d.runError
}

func (d *fakeDatabase) SetVersion(version int, dirty bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.version, d.dirty = version, dirty
	return nil
}

func (d *fakeDatabase) Version() (int, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.version, d.dirty, nil
}

func TestNewRejectsMissingMigrationDirectory(t *testing.T) {
	_, err := New(fstest.MapFS{}, &fakeDatabase{version: migratedb.NilVersion})
	if err == nil {
		t.Fatal("New() error = nil, want missing migration directory error")
	}
}

func TestAdvisoryLockTimeoutError(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{&migratedb.Error{Err: "try lock failed", OrigErr: &pgconn.PgError{Code: "55P03"}}, true},
		{&migratedb.Error{Err: "migration failed", OrigErr: &pgconn.PgError{Code: "55P03"}}, false},
		{&migratedb.Error{Err: "try lock failed", OrigErr: &pgconn.PgError{Code: "57014"}}, false},
	}
	for _, tt := range tests {
		if got := isAdvisoryLockTimeout(tt.err); got != tt.want {
			t.Errorf("isAdvisoryLockTimeout() = %v, want %v", got, tt.want)
		}
	}
	if lockTimeout >= statementTimeout || lockTimeout >= migrateLockTimeout {
		t.Fatal("PostgreSQL lock_timeout must expire before the statement and migrator timeouts")
	}
}

func TestHasMigrations(t *testing.T) {
	tests := []struct {
		name    string
		fsys    fs.FS
		want    bool
		wantErr bool
	}{
		{"empty embedded directory", migrations.Files, false, false},
		{"migration present", fstest.MapFS{
			"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
			"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		}, true, false},
		{"missing down migration", fstest.MapFS{
			"sql/000001_test.up.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		}, false, true},
		{"invalid SQL filename", fstest.MapFS{
			"sql/migration.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
		}, false, true},
		{"missing directory", fstest.MapFS{}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := hasMigrations(tt.fsys)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("hasMigrations() = (%v, %v), want (%v, error=%v)", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestUpWithNoPendingMigrations(t *testing.T) {
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	db := &fakeDatabase{version: 1}
	migrator, err := New(fsys, db)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer migrator.Close()

	if err := migrator.Up(); !errors.Is(err, migrate.ErrNoChange) {
		t.Fatalf("Up() error = %v, want %v", err, migrate.ErrNoChange)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.locked {
		t.Fatal("migration lock was not released")
	}
}

func TestUpHoldsLockAndSerializesConcurrentRuns(t *testing.T) {
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	db := &fakeDatabase{
		version: migratedb.NilVersion,
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	first, err := New(fsys, db)
	if err != nil {
		t.Fatalf("New(first) error = %v", err)
	}
	defer first.Close()

	firstResult := make(chan error, 1)
	go func() { firstResult <- first.Up() }()
	select {
	case <-db.started:
	case <-time.After(time.Second):
		t.Fatal("first migration did not start")
	}

	second, err := New(fsys, db)
	if err != nil {
		t.Fatalf("New(second) error = %v", err)
	}
	defer second.Close()
	if err := second.Up(); !errors.Is(err, migratedb.ErrLocked) {
		t.Fatalf("concurrent Up() error = %v, want %v", err, migratedb.ErrLocked)
	}

	close(db.release)
	if err := <-firstResult; err != nil {
		t.Fatalf("first Up() error = %v", err)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.locked || db.version != 1 || db.dirty {
		t.Fatalf("final database state: locked=%v version=%d dirty=%v", db.locked, db.version, db.dirty)
	}
}

func TestUpFailureLeavesDatabaseDirty(t *testing.T) {
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("INVALID;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	db := &fakeDatabase{version: migratedb.NilVersion, runError: errors.New("migration failed")}
	migrator, err := New(fsys, db)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer migrator.Close()

	if err := migrator.Up(); err == nil {
		t.Fatal("Up() error = nil, want migration failure")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.locked || !db.dirty || db.version != 1 {
		t.Fatalf("final database state: locked=%v version=%d dirty=%v", db.locked, db.version, db.dirty)
	}
}

func TestRunRejectsInvalidConnectionWithoutExposingIt(t *testing.T) {
	const secretURL = "postgres://user:secret-password@localhost:65536/db"
	err := Run(context.Background(), secretURL, migrations.Files, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || strings.Contains(err.Error(), "secret-password") || strings.Contains(err.Error(), secretURL) {
		t.Fatalf("Run() error should be sanitized: %v", err)
	}
}

var _ migratedb.Driver = (*fakeDatabase)(nil)
var _ fs.FS = migrations.Files
