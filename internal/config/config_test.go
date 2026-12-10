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
			t.Setenv("PEPPER_DIR", "")
			t.Setenv("PEPPER_ACTIVE_VERSION", "1")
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
	t.Setenv("PEPPER_DIR", "")
	t.Setenv("PEPPER_ACTIVE_VERSION", "1")
	_, err := Load()
	if err == nil || strings.Contains(err.Error(), "secret-password") {
		t.Fatalf("error should not include database URL: %v", err)
	}
}

func TestLoadDoesNotExposeHTTPAddr(t *testing.T) {
	t.Setenv("HTTP_ADDR", "sensitive-host:not-a-port")
	t.Setenv("DATABASE_URL", "postgres://localhost/db")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("PEPPER_DIR", "")
	t.Setenv("PEPPER_ACTIVE_VERSION", "1")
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
			t.Setenv("PEPPER_DIR", "")
			t.Setenv("PEPPER_ACTIVE_VERSION", "1")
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

func TestLoadPepper(t *testing.T) {
	tests := []struct {
		name        string
		dir         string
		version     string
		wantDir     string
		wantVersion uint16
		wantErr     bool
	}{
		{"defaults", "", "1", "/run/secrets", 1, false},
		{"custom directory", "/run/secrets/api", "32767", "/run/secrets/api", 32767, false},
		{"maximum version", "/run/x", "32767", "/run/x", 32767, false},
		{"missing version", "", "", "", 0, true},
		{"zero version", "", "0", "", 0, true},
		{"too high", "", "32768", "", 0, true},
		{"negative", "", "-1", "", 0, true},
		{"plus sign", "", "+1", "", 0, true},
		{"leading space", "", " 7", "", 0, true},
		{"trailing space", "", "7 ", "", 0, true},
		{"surrounding spaces", "", " 7 ", "", 0, true},
		{"inner space", "", "1 2", "", 0, true},
		{"tab", "", "\t7", "", 0, true},
		{"newline", "", "7\n", "", 0, true},
		{"not numeric", "", "sensitive-version-value", "", 0, true},
		{"exponent", "", "1e3", "", 0, true},
		{"decimal point", "", "1.0", "", 0, true},
		{"leading zero", "", "01", "", 0, true},
		{"multiple leading zeros", "", "007", "", 0, true},
		{"hex", "", "0x1", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HTTP_ADDR", "")
			t.Setenv("DATABASE_URL", "postgres://localhost/db")
			t.Setenv("LOG_LEVEL", "")
			t.Setenv("PEPPER_DIR", tt.dir)
			t.Setenv("PEPPER_ACTIVE_VERSION", tt.version)
			cfg, err := Load()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				if tt.version != "" && strings.Contains(err.Error(), tt.version) {
					t.Fatalf("error exposed the configured value: %v", err)
				}
				return
			}
			if cfg.PepperDir != tt.wantDir {
				t.Fatalf("PepperDir = %q, want %q", cfg.PepperDir, tt.wantDir)
			}
			if cfg.PepperActiveVersion != tt.wantVersion {
				t.Fatalf("PepperActiveVersion = %d, want %d", cfg.PepperActiveVersion, tt.wantVersion)
			}
		})
	}
}
