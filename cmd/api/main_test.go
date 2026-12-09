package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	apihttp "github.com/pabloeferreyra/RinconFacturacionAPI/internal/http"
)

func waitFor[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for test event")
		var zero T
		return zero
	}
}

func startServer(t *testing.T, handler http.Handler, shutdownTimeout time.Duration) (*http.Server, string, context.CancelFunc, <-chan error, *bytes.Buffer) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	go func() { done <- serve(ctx, server, listener, shutdownTimeout, logger) }()
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
		_ = listener.Close()
	})
	return server, "http://" + listener.Addr().String(), cancel, done, &logs
}

func TestServerStartsAndStops(t *testing.T) {
	_, url, cancel, done, logs := startServer(t, apihttp.NewRouter(nil), time.Second)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "{\"status\":\"ok\"}\n" {
		t.Fatalf("health response: status %d, body %q", resp.StatusCode, body)
	}
	cancel()
	if err := waitFor(t, done); err != nil {
		t.Fatalf("server shutdown: %v", err)
	}
	if got := logs.String(); strings.Count(got, "msg=\"HTTP server starting\"") != 1 || strings.Count(got, "msg=\"HTTP server stopped\"") != 1 {
		t.Errorf("unexpected lifecycle logs: %s", got)
	}
}

func TestServerPropagatesListenerError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	err = serve(context.Background(), &http.Server{}, listener, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || errors.Is(err, http.ErrServerClosed) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("serve error = %v, want closed listener error", err)
	}
}

func TestGracefulShutdownWaitsForRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	var releaseOnce sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(finished)
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	server, url, cancel, done, _ := startServer(t, handler, 3*time.Second)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	shuttingDown := make(chan struct{})
	server.RegisterOnShutdown(func() { close(shuttingDown) })
	response := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				err = errors.New("unexpected response status")
			}
		}
		response <- err
	}()
	waitFor(t, started)
	cancel()
	waitFor(t, shuttingDown)
	select {
	case err := <-done:
		t.Fatalf("shutdown returned before request finished: %v", err)
	default:
	}
	select {
	case <-finished:
		t.Fatal("handler finished before it was released")
	default:
	}
	releaseOnce.Do(func() { close(release) })
	waitFor(t, finished)
	if err := waitFor(t, response); err != nil {
		t.Fatalf("request: %v", err)
	}
	if err := waitFor(t, done); err != nil {
		t.Fatalf("server shutdown: %v", err)
	}
}

func TestShutdownTimeoutClosesActiveConnection(t *testing.T) {
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	finished := make(chan struct{})
	var releaseOnce sync.Once
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		defer close(finished)
		started <- r.Context()
		<-release
	})
	_, url, cancel, done, logs := startServer(t, handler, 100*time.Millisecond)
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	response := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
		response <- err
	}()
	requestCtx := waitFor(t, started)
	cancel()
	if err := waitFor(t, done); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "graceful HTTP shutdown") {
		t.Fatalf("shutdown error = %v, want graceful shutdown deadline exceeded", err)
	}
	if strings.Contains(logs.String(), "HTTP server stopped") {
		t.Error("failed shutdown logged as a normal stop")
	}
	waitFor(t, requestCtx.Done())
	if err := waitFor(t, response); err == nil {
		t.Fatal("request succeeded after forced close")
	}
	select {
	case <-finished:
		t.Fatal("handler finished before it was released")
	default:
	}
	releaseOnce.Do(func() { close(release) })
	waitFor(t, finished)
}
