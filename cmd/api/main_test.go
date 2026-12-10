package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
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

func TestSignalContextOnSignal(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			signals := make(chan os.Signal, 2)
			stopped := make(chan struct{})
			var calls atomic.Int32
			ctx, release := signalContext(signals, func() {
				calls.Add(1)
				close(stopped)
			})
			defer release()

			signals <- sig
			waitFor(t, stopped)
			waitFor(t, ctx.Done())
			release()
			release()
			if got := calls.Load(); got != 1 {
				t.Fatalf("stop called %d times, want 1", got)
			}
		})
	}
}

func TestSignalContextOnReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signals := make(chan os.Signal, 2)
		var calls atomic.Int32
		ctx, release := signalContext(signals, func() {
			calls.Add(1)
		})

		release()
		synctest.Wait()
		release()
		if got := calls.Load(); got != 1 {
			t.Fatalf("stop called %d times, want 1", got)
		}
		if err := ctx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("context error = %v, want canceled", err)
		}
	})
}

func TestSignalContextConcurrentSignalAndReturn(t *testing.T) {
	for range 100 {
		signals := make(chan os.Signal, 2)
		var calls atomic.Int32
		_, release := signalContext(signals, func() {
			calls.Add(1)
		})
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			signals <- os.Interrupt
		}()
		go func() {
			defer wg.Done()
			<-start
			release()
		}()
		close(start)
		wg.Wait()
		release()
		if got := calls.Load(); got != 1 {
			t.Fatalf("stop called %d times, want 1", got)
		}
	}
}

func TestSignalContextWaitsForStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signals := make(chan os.Signal, 2)
		started := make(chan struct{})
		unblock := make(chan struct{})
		var unblockOnce sync.Once
		defer unblockOnce.Do(func() { close(unblock) })
		ctx, release := signalContext(signals, func() {
			close(started)
			<-unblock
		})

		signals <- os.Interrupt
		<-started
		released := make(chan struct{})
		go func() {
			release()
			close(released)
		}()
		synctest.Wait()
		select {
		case <-released:
			t.Fatal("release returned before stop finished")
		default:
		}
		select {
		case <-ctx.Done():
			t.Fatal("server context canceled before signal notifications were released")
		default:
		}
		unblockOnce.Do(func() { close(unblock) })
		<-released
		<-ctx.Done()
	})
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
	_, url, cancel, done, logs := startServer(t, apihttp.NewRouter(nil, func(next http.Handler) http.Handler { return next }), time.Second)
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

type failingListener struct {
	net.Listener
	fail      <-chan struct{}
	closed    chan struct{}
	err       error
	accepted  bool
	closeOnce sync.Once
	closeErr  error
}

func (l *failingListener) Accept() (net.Conn, error) {
	if !l.accepted {
		conn, err := l.Listener.Accept()
		if err == nil {
			l.accepted = true
		}
		return conn, err
	}
	select {
	case <-l.fail:
		return nil, l.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *failingListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

func TestServeErrorShutsDownActiveRequest(t *testing.T) {
	tests := []struct {
		name            string
		shutdownTimeout time.Duration
		forced          bool
	}{
		{"graceful", 3 * time.Second, false},
		{"timeout", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			acceptErr := errors.New("accept failed")
			fail := make(chan struct{})
			listener := &failingListener{
				Listener: base,
				fail:     fail,
				closed:   make(chan struct{}),
				err:      &net.OpError{Op: "accept", Net: "tcp", Err: acceptErr},
			}
			started := make(chan struct{})
			release := make(chan struct{})
			finished := make(chan struct{})
			var releaseOnce sync.Once
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				defer close(finished)
				close(started)
				<-release
				w.WriteHeader(http.StatusNoContent)
			})}
			shuttingDown := make(chan struct{})
			server.RegisterOnShutdown(func() { close(shuttingDown) })
			done := make(chan error, 1)
			go func() {
				done <- serve(context.Background(), server, listener, tt.shutdownTimeout, slog.New(slog.NewTextHandler(io.Discard, nil)))
			}()
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				_ = server.Close()
				_ = listener.Close()
			})

			response := make(chan error, 1)
			go func() {
				client := &http.Client{Timeout: 5 * time.Second}
				resp, err := client.Get("http://" + base.Addr().String())
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusNoContent {
						err = errors.New("unexpected response status")
					}
				}
				response <- err
			}()
			waitFor(t, started)
			close(fail)
			waitFor(t, shuttingDown)
			if !tt.forced {
				select {
				case err := <-done:
					t.Fatalf("shutdown returned before request finished: %v", err)
				default:
				}
				releaseOnce.Do(func() { close(release) })
				waitFor(t, finished)
				if err := waitFor(t, response); err != nil {
					t.Fatalf("request: %v", err)
				}
			}

			err = waitFor(t, done)
			var opErr *net.OpError
			if !errors.Is(err, acceptErr) || !errors.As(err, &opErr) {
				t.Fatalf("serve error = %v, want original accept error", err)
			}
			if errors.Is(err, context.DeadlineExceeded) != tt.forced {
				t.Fatalf("serve error = %v, deadline expected = %v", err, tt.forced)
			}
			if tt.forced {
				if err := waitFor(t, response); err == nil {
					t.Fatal("request succeeded after forced close")
				}
				releaseOnce.Do(func() { close(release) })
				waitFor(t, finished)
			}
		})
	}
}
