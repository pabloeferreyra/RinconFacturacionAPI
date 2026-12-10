package dbmigrate

import (
	"bytes"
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
	mu          sync.Mutex
	locked      bool
	version     int
	dirty       bool
	started     chan struct{}
	release     chan struct{}
	runOnce     sync.Once
	runError    error
	lockError   error
	unlockError error
	closeError  error
	closePool   func() error
	closeCalls  int
}

func (d *fakeDatabase) Open(string) (migratedb.Driver, error) { return d, nil }
func (d *fakeDatabase) Close() error {
	d.closeCalls++
	if d.closePool != nil {
		return errors.Join(d.closeError, d.closePool())
	}
	return d.closeError
}
func (d *fakeDatabase) Drop() error { return nil }

func (d *fakeDatabase) Lock() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lockError != nil {
		return d.lockError
	}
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
	return d.unlockError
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
		{"empty directory", fstest.MapFS{"sql/README.md": &fstest.MapFile{Data: []byte("empty")}}, false, false},
		{"embedded migrations", migrations.Files, true, false},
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

func TestRunRejectsInsecureTLS(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	err := Run(context.Background(), "postgres://user:secret-password@localhost/db?sslmode=disable", migrations.Files, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") || strings.Contains(err.Error(), "secret-password") {
		t.Fatalf("Run() error = %v, want sanitized TLS error", err)
	}
}

type closeableMigrations struct {
	fstest.MapFS
	closeErr   error
	closeCalls int
	logs       *bytes.Buffer
}

func (f *closeableMigrations) Close() error {
	f.closeCalls++
	if strings.Contains(f.logs.String(), "database migrations completed") {
		return errors.New("success logged before closing migration source")
	}
	return f.closeErr
}

func TestRunMigrationsClosesBeforeLogging(t *testing.T) {
	const secret = "postgres://user:secret-password@localhost/db"
	tests := []struct {
		name       string
		runErr     error
		sourceErr  error
		driverErr  error
		poolErr    error
		dirty      bool
		noChange   bool
		missingDir bool
		wantErrs   []error
		wantDirty  bool
	}{
		{name: "success"},
		{name: "no pending migrations", noChange: true},
		{name: "source close fails", sourceErr: errors.New(secret), wantErrs: []error{ErrCloseSource}},
		{name: "no pending migrations and close failure", noChange: true, sourceErr: errors.New(secret), wantErrs: []error{ErrCloseSource}},
		{name: "driver close fails", driverErr: errors.New(secret), wantErrs: []error{ErrCloseDatabase}},
		{name: "pool close fails", poolErr: errors.New(secret), wantErrs: []error{ErrCloseDatabase}},
		{name: "migration fails", runErr: errors.New(secret), wantErrs: []error{ErrMigrationFailed}},
		{name: "migration and driver close fail", runErr: errors.New(secret), driverErr: errors.New(secret), wantErrs: []error{ErrMigrationFailed, ErrCloseDatabase}},
		{name: "source and driver close fail", sourceErr: errors.New(secret), driverErr: errors.New(secret), wantErrs: []error{ErrCloseSource, ErrCloseDatabase}},
		{name: "initialization and driver close fail", missingDir: true, driverErr: errors.New(secret), wantErrs: []error{ErrMigrationSourceInit, ErrCloseDatabase}},
		{name: "dirty version and close failure", dirty: true, driverErr: errors.New(secret), wantErrs: []error{ErrCloseDatabase}, wantDirty: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			fsys := &closeableMigrations{
				MapFS: fstest.MapFS{
					"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
					"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
				},
				closeErr: tt.sourceErr,
				logs:     &logs,
			}
			if tt.missingDir {
				fsys.MapFS = fstest.MapFS{}
			}
			poolCloses := 0
			db := &fakeDatabase{
				version:    migratedb.NilVersion,
				runError:   tt.runErr,
				closeError: tt.driverErr,
				closePool: func() error {
					poolCloses++
					return tt.poolErr
				},
			}
			if tt.dirty {
				db.version = 1
				db.dirty = true
			} else if tt.noChange {
				db.version = 1
			}
			err := runMigrations(context.Background(), fsys, db, slog.New(slog.NewTextHandler(&logs, nil)))
			wantFailure := len(tt.wantErrs) > 0 || tt.wantDirty || tt.missingDir
			if (err != nil) != wantFailure {
				t.Fatalf("runMigrations() error = %v, want failure %v", err, wantFailure)
			}
			for _, want := range tt.wantErrs {
				if !errors.Is(err, want) {
					t.Errorf("error %v does not contain %v", err, want)
				}
			}
			if tt.missingDir && !strings.Contains(err.Error(), "initialize embedded migrations") {
				t.Errorf("missing initialization error: %v", err)
			}
			var dirty migrate.ErrDirty
			if errors.As(err, &dirty) != tt.wantDirty || (tt.wantDirty && dirty.Version != 1) {
				t.Errorf("dirty classification = %v, error %v", dirty, err)
			}
			if db.closeCalls != 1 || poolCloses != 1 {
				t.Errorf("driver closes = %d, pool closes = %d, want one each", db.closeCalls, poolCloses)
			}
			if !tt.missingDir && fsys.closeCalls != 1 {
				t.Errorf("source closes = %d, want 1", fsys.closeCalls)
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "secret-password")) {
				t.Errorf("error exposed credentials: %v", err)
			}
			if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), "secret-password") {
				t.Errorf("logs exposed credentials: %s", logs.String())
			}
			wantMessage := "database migrations completed"
			if tt.noChange {
				wantMessage = "no pending database migrations"
			}
			if wantFailure && logs.Len() != 0 {
				t.Errorf("unexpected success log: %s", logs.String())
			} else if !wantFailure && strings.Count(logs.String(), wantMessage) != 1 {
				t.Errorf("unexpected success logs: %s", logs.String())
			}
		})
	}
}

func TestRunMigrationsPreservesCancellationAndFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := &fakeDatabase{
		version:  migratedb.NilVersion,
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		runError: errors.New("postgres://user:secret-password@localhost/db"),
	}
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- runMigrations(ctx, fsys, db, slog.New(slog.NewTextHandler(&logs, nil))) }()
	select {
	case <-db.started:
	case <-time.After(5 * time.Second):
		close(db.release)
		t.Fatal("migration did not start")
	}
	cancel()
	close(db.release)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrMigrationFailed) {
			t.Fatalf("error = %v, want cancellation and migration failure", err)
		}
		if strings.Contains(err.Error(), "secret-password") || strings.Contains(logs.String(), "completed") {
			t.Fatalf("unexpected error or logs: %v, %s", err, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("migration did not stop")
	}
}

func TestNoChangeWithUnlockFailureIsNotSuccess(t *testing.T) {
	db := &fakeDatabase{version: 1, unlockError: errors.New("secret-password")}
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	var logs bytes.Buffer
	err := runMigrations(context.Background(), fsys, db, slog.New(slog.NewTextHandler(&logs, nil)))
	if !errors.Is(err, ErrMigrationFailed) || strings.Contains(err.Error(), "secret-password") || logs.Len() != 0 {
		t.Fatalf("unexpected error or logs: %v, %s", err, logs.String())
	}
}

func TestRunMigrationsSanitizesLockTimeout(t *testing.T) {
	fsys := fstest.MapFS{
		"sql/000001_test.up.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"sql/000001_test.down.sql": &fstest.MapFile{Data: []byte("SELECT 1;")},
	}
	tests := []struct {
		name        string
		err         error
		wantMigrate bool
	}{
		{"PostgreSQL", &migratedb.Error{Err: "try lock failed", OrigErr: &pgconn.PgError{Code: "55P03", Message: "secret-password"}}, false},
		{"migrate", migrate.ErrLockTimeout, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := &fakeDatabase{version: migratedb.NilVersion, lockError: tt.err}
			err := runMigrations(context.Background(), fsys, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if !errors.Is(err, ErrLockTimeout) || errors.Is(err, migrate.ErrLockTimeout) != tt.wantMigrate || strings.Contains(err.Error(), "secret-password") {
				t.Fatalf("error = %v, want sanitized lock timeout", err)
			}
		})
	}
}

func TestInvalidMigrationFilenameIsSanitized(t *testing.T) {
	fsys := fstest.MapFS{"sql/secret-password.sql": &fstest.MapFile{Data: []byte("SELECT 1;")}}
	_, err := hasMigrations(fsys)
	if err == nil || strings.Contains(err.Error(), "secret-password") {
		t.Fatalf("error = %v, want sanitized filename error", err)
	}
}

var _ migratedb.Driver = (*fakeDatabase)(nil)
var _ fs.FS = migrations.Files
