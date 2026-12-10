package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// pepperVersionSource reads the pepper versions used by active API keys.
type pepperVersionSource struct {
	db *pgxpool.Pool
}

func (s pepperVersionSource) ActiveKeyVersions(ctx context.Context) ([]uint16, error) {
	if s.db == nil {
		return nil, errors.New("PostgreSQL pool is not configured")
	}
	rows, err := s.db.Query(ctx, `SELECT DISTINCT hash_key_version FROM api_key WHERE state = 'active'`)
	if err != nil {
		return nil, errors.New("query of active API key versions failed")
	}
	defer rows.Close()
	var versions []uint16
	for rows.Next() {
		var version int16
		if err := rows.Scan(&version); err != nil {
			return nil, errors.New("read of an active API key version failed")
		}
		if version < 1 || version > 32767 {
			return nil, errors.New("active API key version is out of range")
		}
		versions = append(versions, uint16(version))
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("read of active API key versions failed")
	}
	return versions, nil
}
