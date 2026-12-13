package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunErrorContextsAndLoggerLevels(t *testing.T) {
	tests := []struct {
		name        string
		databaseURL string
		logLevel    string
		wantContext string
		wantLevel   slog.Level
	}{
		{"configuration fallback", "", "DEBUG", "load configuration", slog.LevelInfo},
		{"PostgreSQL initialization", "postgres://user:secret@localhost/db?pool_max_conns=invalid", "DEBUG", "initialize PostgreSQL", slog.LevelDebug},
		{"configured warning level", "postgres://user:secret@localhost/db?pool_max_conns=invalid", "WARN", "initialize PostgreSQL", slog.LevelWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HTTP_ADDR", "")
			t.Setenv("DATABASE_URL", tt.databaseURL)
			t.Setenv("LOG_LEVEL", tt.logLevel)
			t.Setenv("PEPPER_DIR", "")
			t.Setenv("PEPPER_ACTIVE_VERSION", "1")
			logger, err := run()
			if err == nil || !strings.Contains(err.Error(), tt.wantContext) {
				t.Fatalf("error = %v, want context %q", err, tt.wantContext)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("error exposed database credentials")
			}
			if !logger.Enabled(context.Background(), tt.wantLevel) || logger.Enabled(context.Background(), tt.wantLevel-1) {
				t.Errorf("logger threshold does not match %v", tt.wantLevel)
			}
		})
	}
}

func TestOpenListenerErrorPreservesCause(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, err = openListener(listener.Addr().String())
	var opErr *net.OpError
	if err == nil || !strings.Contains(err.Error(), "create HTTP listener") || !errors.As(err, &opErr) {
		t.Fatalf("error = %v, want wrapped listener error", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("error exposed database credentials")
	}
}

func TestRunPepperFailuresAreSanitized(t *testing.T) {
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	tests := []struct {
		name    string
		files   map[string]string
		version string
		want    string
	}{
		{"missing active version", map[string]string{"rfk_pepper_v2": key}, "1", "active version 1 is not available"},
		{"invalid content", map[string]string{"rfk_pepper_v1": strings.Repeat("zz", 32)}, "1", "invalid content"},
		{"invalid length", map[string]string{"rfk_pepper_v1": key[:63]}, "1", "invalid length"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HTTP_ADDR", "")
			t.Setenv("DATABASE_URL", "postgres://user:secret@127.0.0.1:1/db?sslmode=verify-full")
			t.Setenv("LOG_LEVEL", "ERROR")
			t.Setenv("PEPPER_DIR", dir)
			t.Setenv("PEPPER_ACTIVE_VERSION", tt.version)
			logger, err := run()
			if err == nil || !strings.Contains(err.Error(), "load pepper") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want load pepper error with %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "create HTTP listener") {
				t.Fatal("listener opened before the pepper was validated")
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "zz") {
				t.Fatal("error exposed sensitive data")
			}
			if logger.Enabled(context.Background(), slog.LevelInfo) {
				t.Error("logger does not respect ERROR level")
			}
		})
	}
}

func TestFatalLogging(t *testing.T) {
	if os.Getenv("RINCON_TEST_FATAL_LOG") == "1" {
		main()
		t.Fatal("main returned without an error exit")
	}
	tests := []struct {
		name        string
		databaseURL string
		context     string
	}{
		{"fallback", "", "load configuration"},
		{"configured", "postgres://user:secret@localhost/db?pool_max_conns=invalid", "initialize PostgreSQL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("RINCON_TEST_FATAL_LOG", "1")
			t.Setenv("HTTP_ADDR", "")
			t.Setenv("DATABASE_URL", tt.databaseURL)
			t.Setenv("LOG_LEVEL", "ERROR")
			t.Setenv("PEPPER_DIR", "")
			t.Setenv("PEPPER_ACTIVE_VERSION", "1")
			cmd := exec.Command(os.Args[0], "-test.run=^TestFatalLogging$")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit error = %v, want exit code 1", err)
			}
			logs := stderr.String()
			if strings.Count(logs, `"level":"ERROR"`) != 1 || strings.Count(logs, `"msg":"service failed"`) != 1 ||
				!strings.Contains(logs, tt.context) || strings.Contains(logs, "secret") {
				t.Errorf("unexpected fatal logs: %s", logs)
			}
		})
	}
}

func TestServeLoggingOnErrorAndAtWarningLevel(t *testing.T) {
	t.Run("listener error", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		err = serve(context.Background(), &http.Server{}, listener, time.Second, logger)
		if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "HTTP server:") {
			t.Fatalf("error = %v, want wrapped listener error", err)
		}
		if strings.Count(logs.String(), "HTTP server starting") != 1 || strings.Contains(logs.String(), "HTTP server stopped") {
			t.Errorf("unexpected lifecycle logs: %s", logs.String())
		}
	})
	t.Run("warning level", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := serve(ctx, &http.Server{}, listener, time.Second, logger); err != nil {
			t.Fatal(err)
		}
		if logs.Len() != 0 {
			t.Errorf("INFO logs emitted at WARN level: %s", logs.String())
		}
	})
}
