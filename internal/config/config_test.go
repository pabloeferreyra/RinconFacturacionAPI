package config

import (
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
	t.Setenv("DATABASE_URL", "not-a-url-with-secret")
	_, err := Load()
	if err == nil || strings.Contains(err.Error(), "not-a-url-with-secret") {
		t.Fatalf("error should not include database URL: %v", err)
	}
}
