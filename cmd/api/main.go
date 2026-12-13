package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/admin"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/auth"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	apihttp "github.com/pabloeferreyra/RinconFacturacionAPI/internal/http"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
)

func main() {
	logger, err := run()
	if err != nil {
		logger.Error("service failed", "error", err)
		os.Exit(1)
	}
}

func run() (*slog.Logger, error) {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := config.Load()
	if err != nil {
		return logger, fmt.Errorf("load configuration: %w", err)
	}
	logger = config.NewLogger(cfg)
	slog.SetDefault(logger)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	ctx, releaseSignals := signalContext(signals, func() { signal.Stop(signals) })
	defer releaseSignals()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return logger, fmt.Errorf("initialize PostgreSQL: %w", err)
	}
	defer db.Close()

	peppers, err := pepper.Load(ctx, pepper.Options{
		Dir:           cfg.PepperDir,
		ActiveVersion: cfg.PepperActiveVersion,
		Required:      pepperVersionSource{db: db},
	})
	if err != nil {
		return logger, fmt.Errorf("load pepper: %w", err)
	}
	logger.Info("pepper loaded", "versions", peppers.Versions(), "active", peppers.ActiveVersion())
	authenticator := auth.New(auth.NewRepository(db), peppers, logger)

	adminAuth := admin.NewAuthService(db)
	adminOps := admin.NewOperatorService(db)
	adminHandler := admin.NewHandler(adminAuth, adminOps)
	adminMux := http.NewServeMux()
	admin.RegisterRoutes(adminMux, adminHandler)
	admin.RegisterReconciliationRoutes(adminMux, db)
	operationHandler := apihttp.NewOperationHandler(db, issuance.NewCreateOperationService(db))
	clientRouter := apihttp.NewRouter(db, authenticator.Middleware, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /operations", operationHandler.CreateOperation)
		mux.HandleFunc("GET /operations/{id}", operationHandler.GetOperation)
	})

	server := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.URL.Path) >= 7 && r.URL.Path[:7] == "/admin/" || r.URL.Path == "/admin" {
				// The login endpoint must be reachable without an existing session.
				if r.URL.Path == "/admin/sessions" && r.Method == http.MethodPost {
					adminMux.ServeHTTP(w, r)
					return
				}
				adminAuth.Middleware(adminMux).ServeHTTP(w, r)
				return
			}
			clientRouter.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	listener, err := openListener(cfg.HTTPAddr)
	if err != nil {
		return logger, err
	}
	return logger, serve(ctx, server, listener, 10*time.Second, logger)
}

func openListener(addr string) (net.Listener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("create HTTP listener: %w", err)
	}
	return listener, nil
}

func signalContext(signals <-chan os.Signal, stop func()) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-signals:
		case <-quit:
		}
		// A second signal can be intercepted between the first receipt and stop.
		// After stop completes, later signals regain the OS default behavior.
		stop()
		cancel()
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() { close(quit) })
		<-done
	}
}

func serve(ctx context.Context, server *http.Server, listener net.Listener, shutdownTimeout time.Duration, logger *slog.Logger) error {
	errs := make(chan error, 1)
	go func() { errs <- server.Serve(listener) }()
	logger.Info("HTTP server starting", "address", server.Addr)

	var serveErr error
	serveReturned := false
	select {
	case serveErr = <-errs:
		serveReturned = true
		if errors.Is(serveErr, http.ErrServerClosed) {
			logger.Info("HTTP server stopped")
			return nil
		}
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	var closeErr error
	if shutdownErr != nil {
		closeErr = server.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("force close HTTP server: %w", closeErr)
		}
		shutdownErr = fmt.Errorf("graceful HTTP shutdown: %w", shutdownErr)
	}
	if !serveReturned {
		serveErr = <-errs
	}
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	} else if serveErr != nil {
		serveErr = fmt.Errorf("HTTP server: %w", serveErr)
	}
	if err := errors.Join(shutdownErr, closeErr, serveErr); err != nil {
		return err
	}
	logger.Info("HTTP server stopped")
	return nil
}
