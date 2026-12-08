package config

import (
	"log/slog"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name, addr, database, wantAddr string
		wantErr                        bool
	}{
		{"defaults", "", "postgres://localhost:5432/db", ":8080", false},
		{"custom address", "127.0.0.1:1234", "postgresql://localhost/db", "127.0.0.1:1234", false},
		{"ipv6 addresses", "[::1]:65535", "postgres://[::1]:65535/db", "[::1]:65535", false},
		{"minimum ports", ":1", "postgres://localhost:1/db", ":1", false},
		{"missing database", "", "", "", true},
		{"invalid scheme", "", "https://localhost/db", "", true},
		{"missing host", "", "postgres:///db", "", true},
		{"missing database name", "", "postgres://localhost/", "", true},
		{"invalid database URL", "", "postgres://localhost/%zz", "", true},
		{"database port zero", "", "postgres://localhost:0/db", "", true},
		{"database port too high", "", "postgres://localhost:65536/db", "", true},
		{"invalid database port", "", "postgres://localhost:invalid/db", "", true},
		{"invalid address", "8080", "postgres://localhost/db", "", true},
		{"missing HTTP port", "localhost:", "postgres://localhost/db", "", true},
		{"HTTP port zero", ":0", "postgres://localhost/db", "", true},
		{"HTTP port too high", ":65536", "postgres://localhost/db", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HTTP_ADDR", tt.addr)
			t.Setenv("DATABASE_URL", tt.database)
			t.Setenv("LOG_LEVEL", "")
			cfg, err := Load()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && cfg.HTTPAddr != tt.wantAddr {
				t.Fatalf("HTTPAddr = %q, want %q", cfg.HTTPAddr, tt.wantAddr)
			}
			if err == nil && cfg.DatabaseURL != tt.database {
				t.Fatal("DatabaseURL differs from input")
			}
		})
	}
}

func TestLoadDoesNotExposeDatabaseURL(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("DATABASE_URL", "postgres://user:secret-password@localhost:65536/db")
	t.Setenv("LOG_LEVEL", "")
	_, err := Load()
	if err == nil || strings.Contains(err.Error(), "secret-password") {
		t.Fatalf("error should not include database URL: %v", err)
	}
}

func TestLoadDoesNotExposeHTTPAddr(t *testing.T) {
	t.Setenv("HTTP_ADDR", "sensitive-host:not-a-port")
	t.Setenv("DATABASE_URL", "postgres://localhost/db")
	t.Setenv("LOG_LEVEL", "")
	_, err := Load()
	if err == nil || strings.Contains(err.Error(), "sensitive-host") {
		t.Fatalf("error should not include HTTP address: %v", err)
	}
}

func TestLoadLogLevel(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    slog.Level
		wantErr bool
	}{
		{"default", "", slog.LevelInfo, false},
		{"debug", " debug ", slog.LevelDebug, false},
		{"info", "INFO", slog.LevelInfo, false},
		{"warn", "WARN", slog.LevelWarn, false},
		{"error", "ERROR", slog.LevelError, false},
		{"invalid", "invalid-secret-value", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HTTP_ADDR", "")
			t.Setenv("DATABASE_URL", "postgres://localhost/db")
			t.Setenv("LOG_LEVEL", tt.value)
			cfg, err := Load()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), tt.value) {
				t.Fatal("error should not include LOG_LEVEL value")
			}
			if err == nil && cfg.LogLevel != tt.want {
				t.Fatalf("LogLevel = %v, want %v", cfg.LogLevel, tt.want)
			}
		})
	}
}
