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

func TestRunListenerErrorPreservesCause(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("HTTP_ADDR", listener.Addr().String())
	t.Setenv("DATABASE_URL", "postgres://user:secret@127.0.0.1:1/db?sslmode=verify-full")
	t.Setenv("LOG_LEVEL", "ERROR")
	logger, err := run()
	var opErr *net.OpError
	if err == nil || !strings.Contains(err.Error(), "create HTTP listener") || !errors.As(err, &opErr) {
		t.Fatalf("error = %v, want wrapped listener error", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("error exposed database credentials")
	}
	if logger.Enabled(context.Background(), slog.LevelInfo) || !logger.Enabled(context.Background(), slog.LevelError) {
		t.Error("logger does not respect ERROR level")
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
			cmd := exec.Command(os.Args[0], "-test.run=^TestFatalLogging$")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit error = %v, want exit code 1", err)
			}
			logs := stderr.String()
			if strings.Count(logs, "level=ERROR") != 1 || strings.Count(logs, `msg="service failed"`) != 1 ||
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
