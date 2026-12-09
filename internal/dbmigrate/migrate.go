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
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
)

const (
	connectionTimeout  = 10 * time.Second
	lockTimeout        = 10 * time.Second
	migrateLockTimeout = 30 * time.Second
	statementTimeout   = 30 * time.Second
)

var (
	ErrMigrationSourceInit = errors.New("could not initialize embedded migrations")
	ErrMigrationFailed     = errors.New("migration failed; the database may be dirty and requires inspection")
	ErrLockTimeout         = errors.New("timed out waiting for the PostgreSQL migration lock")
	ErrCloseSource         = errors.New("could not close migration source")
	ErrCloseDatabase       = errors.New("could not close migration database driver or pool")
	ErrClosePool           = errors.New("could not close migration database pool")
	ErrCloseConnection     = errors.New("could not close migration database connection")
)

type dirtyMigrationError struct {
	cause migrate.ErrDirty
}

func (e dirtyMigrationError) Error() string {
	return fmt.Sprintf("database schema is dirty at version %d; manual recovery is required", e.cause.Version)
}

func (e dirtyMigrationError) Unwrap() error { return e.cause }

func closeError(err, category error) error {
	if err != nil {
		return category
	}
	return nil
}

func New(fsys fs.FS, databaseDriver migratedb.Driver) (*migrate.Migrate, error) {
	migrationSource, err := iofs.New(fsys, "sql")
	if err != nil {
		return nil, ErrMigrationSourceInit
	}

	migrator, err := migrate.NewWithInstance("embedded", migrationSource, "pgx5", databaseDriver)
	if err != nil {
		return nil, errors.Join(errors.New("could not initialize migration runner"), closeError(migrationSource.Close(), ErrCloseSource))
	}
	migrator.LockTimeout = migrateLockTimeout
	return migrator, nil
}

func Run(ctx context.Context, databaseURL string, fsys fs.FS, logger *slog.Logger) error {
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
	if err := database.ValidateTLS(&connConfig.Config); err != nil {
		return err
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

	pingCtx, cancel := context.WithTimeout(ctx, connectionTimeout)
	err = db.PingContext(pingCtx)
	cancel()
	if err != nil {
		pingErr := errors.New("could not connect to PostgreSQL for migrations")
		if ctx.Err() != nil {
			pingErr = ctx.Err()
		}
		return errors.Join(pingErr, closeError(db.Close(), ErrClosePool))
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, closeError(db.Close(), ErrClosePool))
	}

	databaseDriver, err := migratepgx.WithInstance(db, &migratepgx.Config{
		StatementTimeout: statementTimeout,
	})
	if err != nil {
		// WithInstance does not close its reserved connection on initialization failure.
		closeCtx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		closeErr := connection.Close(closeCtx)
		cancel()
		initErr := errors.New("could not initialize PostgreSQL migration driver")
		if isAdvisoryLockTimeout(err) {
			initErr = ErrLockTimeout
		}
		return errors.Join(ctx.Err(), initErr, closeError(closeErr, ErrCloseConnection), closeError(db.Close(), ErrClosePool))
	}

	return runMigrations(ctx, fsys, databaseDriver, logger)
}

func runMigrations(ctx context.Context, fsys fs.FS, databaseDriver migratedb.Driver, logger *slog.Logger) error {
	migrator, err := New(fsys, databaseDriver)
	if err != nil {
		return errors.Join(err, closeError(databaseDriver.Close(), ErrCloseDatabase))
	}
	message, runErr := applyMigrations(ctx, fsys, migrator)
	sourceErr, databaseErr := migrator.Close()
	if err := errors.Join(runErr, closeError(sourceErr, ErrCloseSource), closeError(databaseErr, ErrCloseDatabase)); err != nil {
		return err
	}
	logger.Info(message)
	return nil
}

func applyMigrations(ctx context.Context, fsys fs.FS, migrator *migrate.Migrate) (string, error) {
	hasMigrations, err := hasMigrations(fsys)
	if err != nil {
		return "", err
	}
	_, _, versionErr := migrator.Version()
	if versionErr != nil && !errors.Is(versionErr, migrate.ErrNilVersion) {
		return "", errors.New("could not read the database migration version")
	}
	if !hasMigrations {
		if !errors.Is(versionErr, migrate.ErrNilVersion) {
			return "", errors.New("migration files are missing for a database with an applied version")
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return "no pending database migrations", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	stop := context.AfterFunc(ctx, func() {
		select {
		case migrator.GracefulStop <- true:
		default:
		}
	})
	err = migrator.Up()
	stop()
	if err == migrate.ErrNoChange {
		return "no pending database migrations", ctx.Err()
	}
	var migrationErr error
	if err != nil {
		var dirtyErr migrate.ErrDirty
		if errors.As(err, &dirtyErr) {
			migrationErr = dirtyMigrationError{cause: dirtyErr}
			if err != dirtyErr {
				migrationErr = errors.Join(migrationErr, ErrMigrationFailed)
			}
		} else if errors.Is(err, migrate.ErrLockTimeout) {
			migrationErr = errors.Join(ErrLockTimeout, migrate.ErrLockTimeout)
		} else if isAdvisoryLockTimeout(err) {
			migrationErr = ErrLockTimeout
		} else {
			migrationErr = ErrMigrationFailed
		}
	}
	return "database migrations completed", errors.Join(ctx.Err(), migrationErr)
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
			return false, errors.New("invalid SQL migration filename")
		}
		versionPrefix, _, found := strings.Cut(entry.Name(), "_")
		if !found || len(versionPrefix) != 6 || migration.Identifier == "" {
			return false, errors.New("invalid SQL migration filename")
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
