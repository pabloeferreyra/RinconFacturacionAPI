package database

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func ValidateTLS(cfg *pgconn.Config) error {
	if cfg == nil || cfg.Host == "" || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != cfg.Host {
		return errors.New("PostgreSQL requires TLS with certificate and hostname verification (sslmode=verify-full)")
	}
	for _, fallback := range cfg.Fallbacks {
		if fallback == nil || fallback.Host == "" || fallback.TLSConfig == nil || fallback.TLSConfig.InsecureSkipVerify || fallback.TLSConfig.ServerName != fallback.Host {
			return errors.New("PostgreSQL requires TLS with certificate and hostname verification (sslmode=verify-full)")
		}
	}
	return nil
}

func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	if err := ValidateTLS(&cfg.ConnConfig.Config); err != nil {
		return nil, err
	}
	if cfg.HealthCheckPeriod <= 0 {
		return nil, errors.New("PostgreSQL pool health check period must be positive")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("could not initialize PostgreSQL pool")
	}
	return pool, nil
}
