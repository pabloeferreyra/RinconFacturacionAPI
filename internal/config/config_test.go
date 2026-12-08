package config

import (
	"log/slog"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name, addr, database string
		wantErr              bool
	}{
		{"defaults", "", "postgres://localhost:5432/db", false},
		{"custom address", "127.0.0.1:1234", "postgresql://localhost/db", false},
		{"missing database", "", "", true},
		{"invalid scheme", "", "https://localhost/db", true},
		{"missing host", "", "postgres:///db", true},
		{"missing database name", "", "postgres://localhost/", true},
		{"invalid address", "8080", "postgres://localhost/db", true},
		{"invalid port", ":99999", "postgres://localhost/db", true},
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
			if err == nil && tt.addr == "" && cfg.HTTPAddr != ":8080" {
				t.Fatalf("default address = %q", cfg.HTTPAddr)
			}
		})
	}
}

func TestLoadDoesNotExposeDatabaseURL(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("DATABASE_URL", "not-a-url-with-secret")
	t.Setenv("LOG_LEVEL", "")
	_, err := Load()
	if err == nil || strings.Contains(err.Error(), "not-a-url-with-secret") {
		t.Fatalf("error should not include database URL: %v", err)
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
