package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratedb "github.com/golang-migrate/migrate/v4/database"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	connectionTimeout  = 10 * time.Second
	lockTimeout        = 10 * time.Second
	migrateLockTimeout = 30 * time.Second
	statementTimeout   = 30 * time.Second
)

func New(fsys fs.FS, databaseDriver migratedb.Driver) (*migrate.Migrate, error) {
	migrationSource, err := iofs.New(fsys, "sql")
	if err != nil {
		return nil, errors.New("could not initialize embedded migrations")
	}

	migrator, err := migrate.NewWithInstance("embedded", migrationSource, "pgx5", databaseDriver)
	if err != nil {
		_ = migrationSource.Close()
		return nil, errors.New("could not initialize migration runner")
	}
	migrator.LockTimeout = migrateLockTimeout
	return migrator, nil
}

func Run(ctx context.Context, databaseURL string, fsys fs.FS, logger *slog.Logger) (result error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	connConfig, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	connConfig.RuntimeParams["statement_timeout"] = statementTimeout.String()
	connConfig.RuntimeParams["lock_timeout"] = lockTimeout.String()

	var connection *pgx.Conn
	db := stdlib.OpenDB(*connConfig, stdlib.OptionAfterConnect(func(_ context.Context, conn *pgx.Conn) error {
		connection = conn
		return nil
	}))
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer func() {
		if err := db.Close(); err != nil && result == nil {
			result = errors.New("could not close migration database connection")
		}
	}()

	pingCtx, cancel := context.WithTimeout(ctx, connectionTimeout)
	err = db.PingContext(pingCtx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("could not connect to PostgreSQL for migrations")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	databaseDriver, err := migratepgx.WithInstance(db, &migratepgx.Config{
		StatementTimeout: statementTimeout,
	})
	if err != nil {
		// WithInstance does not close its reserved connection on initialization failure.
		closeCtx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		closeErr := connection.Close(closeCtx)
		cancel()
		if closeErr != nil {
			return errors.Join(errors.New("could not initialize PostgreSQL migration driver"), errors.New("could not close migration database connection"))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isAdvisoryLockTimeout(err) {
			return errors.New("timed out waiting for the PostgreSQL migration lock")
		}
		return errors.New("could not initialize PostgreSQL migration driver")
	}

	migrator, err := New(fsys, databaseDriver)
	if err != nil {
		_ = databaseDriver.Close()
		return err
	}
	defer func() {
		sourceErr, databaseErr := migrator.Close()
		if (sourceErr != nil || databaseErr != nil) && result == nil {
			result = errors.New("could not close migration resources")
		}
	}()

	hasMigrations, err := hasMigrations(fsys)
	if err != nil {
		return err
	}
	_, _, versionErr := migrator.Version()
	if versionErr != nil && !errors.Is(versionErr, migrate.ErrNilVersion) {
		return errors.New("could not read the database migration version")
	}
	if !hasMigrations {
		if !errors.Is(versionErr, migrate.ErrNilVersion) {
			return errors.New("migration files are missing for a database with an applied version")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		logger.Info("no pending database migrations")
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	stop := context.AfterFunc(ctx, func() {
		select {
		case migrator.GracefulStop <- true:
		default:
		}
	})
	err = migrator.Up()
	stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, migrate.ErrNoChange) {
		logger.Info("no pending database migrations")
		return nil
	}
	if err != nil {
		var dirtyErr migrate.ErrDirty
		if errors.As(err, &dirtyErr) {
			return fmt.Errorf("database schema is dirty at version %d; manual recovery is required", dirtyErr.Version)
		}
		if errors.Is(err, migrate.ErrLockTimeout) || isAdvisoryLockTimeout(err) {
			return errors.New("timed out waiting for the PostgreSQL migration lock")
		}
		return errors.New("migration failed; the database may be dirty and requires inspection")
	}

	logger.Info("database migrations completed")
	return nil
}

func isAdvisoryLockTimeout(err error) bool {
	var driverErr *migratedb.Error
	if !errors.As(err, &driverErr) || driverErr.Err != "try lock failed" {
		return false
	}
	var pgErr *pgconn.PgError
	return errors.As(driverErr.OrigErr, &pgErr) && pgErr.Code == "55P03"
}

func hasMigrations(fsys fs.FS) (bool, error) {
	entries, err := fs.ReadDir(fsys, "sql")
	if err != nil {
		return false, errors.New("could not read embedded migrations")
	}
	type migrationPair struct {
		identifier string
		directions uint8
	}
	versions := make(map[uint]migrationPair)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		migration, err := source.DefaultParse(entry.Name())
		if err != nil {
			return false, fmt.Errorf("invalid SQL migration filename %q", entry.Name())
		}
		versionPrefix, _, found := strings.Cut(entry.Name(), "_")
		if !found || len(versionPrefix) != 6 || migration.Identifier == "" {
			return false, fmt.Errorf("invalid SQL migration filename %q", entry.Name())
		}
		pair := versions[migration.Version]
		if pair.identifier != "" && pair.identifier != migration.Identifier {
			return false, fmt.Errorf("migration version %d has inconsistent descriptions", migration.Version)
		}
		pair.identifier = migration.Identifier
		var direction uint8
		switch migration.Direction {
		case source.Up:
			direction = 1
		case source.Down:
			direction = 2
		}
		if pair.directions&direction != 0 {
			return false, fmt.Errorf("migration version %d has duplicate files", migration.Version)
		}
		pair.directions |= direction
		versions[migration.Version] = pair
	}
	for version, pair := range versions {
		if pair.directions != 3 {
			return false, fmt.Errorf("migration version %d requires up and down SQL files", version)
		}
	}
	return len(versions) > 0, nil
}
