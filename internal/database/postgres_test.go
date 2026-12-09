package database

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestValidateTLS(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		envMode string
		wantErr bool
	}{
		{"default prefer", "postgres://user:secret@localhost/db", "", true},
		{"disabled", "postgres://user:secret@localhost/db?sslmode=disable", "", true},
		{"allow", "postgres://user:secret@localhost/db?sslmode=allow", "", true},
		{"prefer", "postgres://user:secret@localhost/db?sslmode=prefer", "", true},
		{"require", "postgres://user:secret@localhost/db?sslmode=require", "", true},
		{"verify ca only", "postgres://user:secret@localhost/db?sslmode=verify-ca", "", true},
		{"verify full", "postgres://user:secret@localhost/db?sslmode=verify-full", "", false},
		{"environment verify full", "postgres://user:secret@localhost/db", "verify-full", false},
		{"environment insecure", "postgres://user:secret@localhost/db", "disable", true},
		{"url overrides environment", "postgres://user:secret@localhost/db?sslmode=disable", "verify-full", true},
		{"ssl alias alone is insecure", "postgres://user:secret@localhost/db?ssl=true", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PGSSLMODE", tt.envMode)
			t.Setenv("PGSSLROOTCERT", "")
			t.Setenv("PGSERVICE", "")
			cfg, err := pgx.ParseConfig(tt.url)
			if err != nil {
				t.Fatalf("parse test configuration: %v", err)
			}
			err = ValidateTLS(&cfg.Config)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateTLS() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), tt.url)) {
				t.Fatal("TLS error exposed connection credentials")
			}
		})
	}
}

func TestValidateTLSMultipleHosts(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")
	t.Setenv("PGSERVICE", "")
	cfg, err := pgx.ParseConfig("postgres://primary.example,second.example,third.example:5432/db?sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTLS(&cfg.Config); err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "primary.example" || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != cfg.Host {
		t.Fatal("primary host does not verify its own hostname")
	}
	hosts := []string{"second.example", "third.example"}
	if len(cfg.Fallbacks) != len(hosts) {
		t.Fatalf("fallback count = %d, want %d", len(cfg.Fallbacks), len(hosts))
	}
	for i, fallback := range cfg.Fallbacks {
		if fallback == nil || fallback.Host != hosts[i] || fallback.TLSConfig == nil ||
			fallback.TLSConfig.InsecureSkipVerify || fallback.TLSConfig.ServerName != fallback.Host {
			t.Errorf("fallback %d does not verify its own hostname", i)
		}
	}
}

func TestValidateTLSRejectsIncompleteConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		change func(*pgconn.Config)
	}{
		{"missing primary host", func(c *pgconn.Config) { c.Host = "" }},
		{"missing primary TLS", func(c *pgconn.Config) { c.TLSConfig = nil }},
		{"primary skips certificate verification", func(c *pgconn.Config) { c.TLSConfig.InsecureSkipVerify = true }},
		{"missing primary server name", func(c *pgconn.Config) { c.TLSConfig.ServerName = "" }},
		{"wrong primary server name", func(c *pgconn.Config) { c.TLSConfig.ServerName = "other.example" }},
		{"nil fallback", func(c *pgconn.Config) { c.Fallbacks[0] = nil }},
		{"missing fallback host", func(c *pgconn.Config) { c.Fallbacks[0].Host = "" }},
		{"missing fallback TLS", func(c *pgconn.Config) { c.Fallbacks[0].TLSConfig = nil }},
		{"fallback skips certificate verification", func(c *pgconn.Config) { c.Fallbacks[0].TLSConfig.InsecureSkipVerify = true }},
		{"missing fallback server name", func(c *pgconn.Config) { c.Fallbacks[0].TLSConfig.ServerName = "" }},
		{"wrong fallback server name", func(c *pgconn.Config) { c.Fallbacks[0].TLSConfig.ServerName = "primary.example" }},
	}
	if err := ValidateTLS(nil); err == nil {
		t.Error("nil configuration accepted")
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &pgconn.Config{
				Host:      "primary.example",
				TLSConfig: &tls.Config{ServerName: "primary.example"},
				Fallbacks: []*pgconn.FallbackConfig{{
					Host:      "fallback.example",
					TLSConfig: &tls.Config{ServerName: "fallback.example"},
				}},
			}
			tt.change(cfg)
			if err := ValidateTLS(cfg); err == nil {
				t.Fatal("incomplete or insecure configuration accepted")
			}
		})
	}
}

func TestOpenRejectsInsecureTLS(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	pool, err := Open(context.Background(), "postgres://user:secret@localhost/db?sslmode=disable")
	if pool != nil {
		pool.Close()
		t.Fatal("Open returned a pool for an insecure connection")
	}
	if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("Open error = %v, want sanitized TLS error", err)
	}
}

func TestOpenHealthCheckPeriod(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGSSLROOTCERT", "")
	t.Setenv("PGSSLCERT", "")
	t.Setenv("PGSSLKEY", "")
	t.Setenv("PGSERVICE", "")

	tests := []struct {
		name    string
		period  string
		wantErr bool
	}{
		{"default", "", false},
		{"positive", "&pool_health_check_period=5s", false},
		{"zero", "&pool_health_check_period=0s", true},
		{"negative", "&pool_health_check_period=-1s", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := "postgres://user:secret@localhost/db?sslmode=verify-full&pool_min_conns=0&pool_min_idle_conns=0" + tt.period
			cfg, err := pgxpool.ParseConfig(url)
			if err != nil {
				t.Fatal("could not parse test configuration")
			}
			pool, err := Open(context.Background(), url)
			if tt.wantErr {
				if pool != nil {
					pool.Close()
					t.Fatal("Open returned a pool for an invalid health check period")
				}
				if err == nil || !strings.Contains(err.Error(), "health check period") ||
					strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), url) {
					t.Fatalf("Open error = %v, want sanitized health check period error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			if pool == nil {
				t.Fatal("Open returned a nil pool")
			}
			defer pool.Close()
			if got := pool.Config().HealthCheckPeriod; got <= 0 || got != cfg.HealthCheckPeriod {
				t.Fatalf("health check period = %v, want %v", got, cfg.HealthCheckPeriod)
			}
		})
	}
}
