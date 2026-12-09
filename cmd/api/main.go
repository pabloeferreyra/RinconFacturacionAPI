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
	"syscall"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	apihttp "github.com/pabloeferreyra/RinconFacturacionAPI/internal/http"
)

func main() {
	logger, err := run()
	if err != nil {
		logger.Error("service failed", "error", err)
		os.Exit(1)
	}
}

func run() (*slog.Logger, error) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := config.Load()
	if err != nil {
		return logger, fmt.Errorf("load configuration: %w", err)
	}
	logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return logger, fmt.Errorf("initialize PostgreSQL: %w", err)
	}
	defer db.Close()

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           apihttp.NewRouter(db),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	listener, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return logger, fmt.Errorf("create HTTP listener: %w", err)
	}
	return logger, serve(ctx, server, listener, 10*time.Second, logger)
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
