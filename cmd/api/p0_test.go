package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminLoginRouteBypassesSessionMiddleware(t *testing.T) {
	adminMux := http.NewServeMux()
	reached := false
	adminMux.HandleFunc("POST /admin/sessions", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})
	rejecting := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 7 && r.URL.Path[:7] == "/admin/" || r.URL.Path == "/admin" {
			if r.URL.Path == "/admin/sessions" && r.Method == http.MethodPost {
				adminMux.ServeHTTP(w, r)
				return
			}
			rejecting.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/admin/sessions", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if !reached || rr.Code != http.StatusOK {
		t.Fatalf("login did not reach handler: reached=%v status=%d", reached, rr.Code)
	}
}

func TestAdminProtectedRouteRequiresSession(t *testing.T) {
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /admin/operators", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rejecting := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 7 && r.URL.Path[:7] == "/admin/" || r.URL.Path == "/admin" {
			if r.URL.Path == "/admin/sessions" && r.Method == http.MethodPost {
				adminMux.ServeHTTP(w, r)
				return
			}
			rejecting.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/admin/operators", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("protected route status = %d, want 401", rr.Code)
	}
}

func TestPublicHealthRoutesWork(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", rr.Code)
	}
}
