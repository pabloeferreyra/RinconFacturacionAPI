package http

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

type Pinger interface {
	Ping(context.Context) error
}

func NewRouter(db Pinger, authentication func(http.Handler) http.Handler) http.Handler {
	private := http.NewServeMux()
	return newRouter(db, private, authentication)
}

func newRouter(db Pinger, private *http.ServeMux, authentication func(http.Handler) http.Handler) http.Handler {
	public := http.NewServeMux()
	public.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, "ok")
	})
	public.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			respond(w, http.StatusServiceUnavailable, "not_ready")
			return
		}
		respond(w, http.StatusOK, "ready")
	})
	privateHandler := authentication(private)
	mux := http.NewServeMux()
	mux.Handle("/healthz", public)
	mux.Handle("/readyz", public)
	mux.Handle("/", privateHandler)
	return mux
}

func respond(w http.ResponseWriter, status int, state string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": state})
}
