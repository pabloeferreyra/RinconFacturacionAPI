package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error { return f(ctx) }

func newTestRouter(db Pinger) http.Handler {
	return NewRouter(db, func(next http.Handler) http.Handler { return next })
}

func TestHealthEndpoints(t *testing.T) {
	const internalError = "internal database credentials"
	tests := []struct {
		name      string
		path      string
		pingErr   error
		wait      bool
		status    int
		state     string
		pingCalls int
	}{
		{"health does not ping", "/healthz", errors.New(internalError), false, http.StatusOK, "ok", 0},
		{"ready", "/readyz", nil, false, http.StatusOK, "ready", 1},
		{"dependency error", "/readyz", errors.New(internalError), false, http.StatusServiceUnavailable, "not_ready", 1},
		{"dependency timeout", "/readyz", nil, true, http.StatusServiceUnavailable, "not_ready", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			var waitErr error
			handler := newTestRouter(pingerFunc(func(ctx context.Context) error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Error("missing readiness deadline")
				} else if remaining := time.Until(deadline); remaining <= 0 || remaining > 2*time.Second {
					t.Errorf("readiness deadline is not within 2 seconds: %v", remaining)
				}
				if tt.wait {
					<-ctx.Done()
					waitErr = ctx.Err()
					return waitErr
				}
				return tt.pingErr
			}))

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			request := httptest.NewRequest(http.MethodGet, tt.path, nil).WithContext(ctx)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != tt.status {
				t.Errorf("status = %d, want %d", recorder.Code, tt.status)
			}
			if got := recorder.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			var body map[string]string
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid JSON response: %v", err)
			}
			if len(body) != 1 || body["status"] != tt.state {
				t.Errorf("body = %v, want status %q only", body, tt.state)
			}
			if strings.Contains(recorder.Body.String(), internalError) {
				t.Error("response exposed internal error")
			}
			if calls != tt.pingCalls {
				t.Errorf("Ping calls = %d, want %d", calls, tt.pingCalls)
			}
			if tt.wait && !errors.Is(waitErr, context.DeadlineExceeded) {
				t.Errorf("Ping context error = %v, want deadline exceeded", waitErr)
			}
		})
	}
}

func TestReadinessWithCanceledContext(t *testing.T) {
	var pingErr error
	calls := 0
	handler := newTestRouter(pingerFunc(func(ctx context.Context) error {
		calls++
		pingErr = ctx.Err()
		return pingErr
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if calls != 1 || !errors.Is(pingErr, context.Canceled) {
		t.Errorf("Ping calls = %d, context error = %v; want 1 and context.Canceled", calls, pingErr)
	}
	if recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	var body map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if len(body) != 1 || body["status"] != "not_ready" {
		t.Errorf("body = %v, want status not_ready only", body)
	}
}

func TestHeadEndpoints(t *testing.T) {
	tests := []struct {
		path      string
		pingCalls int32
	}{
		{"/healthz", 0},
		{"/readyz", 1},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(newTestRouter(pingerFunc(func(context.Context) error {
				calls.Add(1)
				return nil
			})))
			defer server.Close()

			resp, err := server.Client().Head(server.URL + tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			if len(body) != 0 {
				t.Errorf("HEAD response body = %q, want empty", body)
			}
			if got := calls.Load(); got != tt.pingCalls {
				t.Errorf("Ping calls = %d, want %d", got, tt.pingCalls)
			}
		})
	}
}

func TestMethodsAndUnknownRoutes(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		status int
		allow  string
		body   string
	}{
		{"health method not allowed", http.MethodPost, "/healthz", http.StatusMethodNotAllowed, "GET, HEAD", "Method Not Allowed\n"},
		{"readiness method not allowed", http.MethodPost, "/readyz", http.StatusMethodNotAllowed, "GET, HEAD", "Method Not Allowed\n"},
		{"unknown route", http.MethodGet, "/unknown", http.StatusNotFound, "", "404 page not found\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			handler := newTestRouter(pingerFunc(func(context.Context) error {
				calls++
				return nil
			}))
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(tt.method, tt.path, nil))
			if recorder.Code != tt.status {
				t.Errorf("status = %d, want %d", recorder.Code, tt.status)
			}
			if got := recorder.Header().Get("Allow"); got != tt.allow {
				t.Errorf("Allow = %q, want %q", got, tt.allow)
			}
			if got := recorder.Body.String(); got != tt.body {
				t.Errorf("body = %q, want %q", got, tt.body)
			}
			if calls != 0 {
				t.Errorf("unexpected Ping calls = %d", calls)
			}
		})
	}
}

func TestRouterLeavesHealthPublicAndProtectsOtherPaths(t *testing.T) {
	var calls atomic.Int32
	handler := NewRouter(pingerFunc(func(context.Context) error { return nil }), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		})
	})
	for _, path := range []string{"/healthz", "/readyz"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("%s status=%d, want 200", path, recorder.Code)
		}

	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/private", nil))
	if recorder.Code != http.StatusUnauthorized || calls.Load() != 1 {
		t.Errorf("protected path status=%d middleware calls=%d", recorder.Code, calls.Load())
	}
}

func TestPrivateRouterIsAlwaysWrapped(t *testing.T) {
	private := http.NewServeMux()
	private.HandleFunc("GET /private", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	var calls int
	handler := newRouter(pingerFunc(func(context.Context) error { return nil }), private, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	private.HandleFunc("GET /added-later", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	tests := []struct {
		method, path, authorization string
		status                      int
		allow                       string
		middleware                  bool
	}{
		{http.MethodGet, "/healthz", "", http.StatusOK, "", false},
		{http.MethodGet, "/readyz", "", http.StatusOK, "", false},
		{http.MethodPost, "/healthz", "", http.StatusMethodNotAllowed, "GET, HEAD", false},
		{http.MethodPost, "/readyz", "", http.StatusMethodNotAllowed, "GET, HEAD", false},
		{http.MethodGet, "/private", "", http.StatusUnauthorized, "", true},
		{http.MethodGet, "/added-later", "", http.StatusUnauthorized, "", true},
		{http.MethodGet, "/private", "valid", http.StatusNoContent, "", true},
		{http.MethodGet, "/added-later", "valid", http.StatusNoContent, "", true},
		{http.MethodPost, "/private", "valid", http.StatusMethodNotAllowed, "GET, HEAD", true},
		{http.MethodGet, "/unknown", "valid", http.StatusNotFound, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path+" "+tt.authorization, func(t *testing.T) {
			before := calls
			request := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.authorization != "" {
				request.Header.Set("Authorization", tt.authorization)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tt.status || recorder.Header().Get("Allow") != tt.allow {
				t.Errorf("status=%d Allow=%q, want %d %q", recorder.Code, recorder.Header().Get("Allow"), tt.status, tt.allow)
			}
			if (calls > before) != tt.middleware {
				t.Errorf("middleware called=%v, want %v", calls > before, tt.middleware)
			}
		})
	}
}
