package http

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakePinger struct{ err error }

func (p fakePinger) Ping(context.Context) error { return p.err }

func TestHealthEndpoints(t *testing.T) {
	tests := []struct {
		name, method, path, body string
		pingErr                  error
		status                   int
	}{
		{"live even when db fails", "GET", "/healthz", `"ok"`, errors.New("secret"), 200},
		{"ready", "GET", "/readyz", `"ready"`, nil, 200},
		{"not ready", "GET", "/readyz", `"not_ready"`, errors.New("secret"), 503},
		{"wrong method", "POST", "/healthz", "", nil, 405},
		{"unknown endpoint", "GET", "/unknown", "", nil, 404},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			NewRouter(fakePinger{tt.pingErr}).ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, nil))
			if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.body) || strings.Contains(w.Body.String(), "secret") {
				t.Fatalf("status %d, body %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestReadinessPassesDeadline(t *testing.T) {
	handler := NewRouter(pingerFunc(func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("missing readiness deadline")
		}
		return nil
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/readyz", nil))
}

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error { return f(ctx) }
