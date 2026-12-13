package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance/worker"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("worker failed", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	logger = config.NewLogger(cfg)
	slog.SetDefault(logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("initialize PostgreSQL: %w", err)
	}
	defer db.Close()

	keyringCfg := keyring.Config{
		Directory:   envString("MK_SECRET_DIR", "/run/secrets"),
		Environment: envString("CRYPTO_ENVIRONMENT", "production"),
		Versions:    parseVersions(os.Getenv("MK_VERSIONS")),
	}
	keys, err := keyring.Load(keyringCfg)
	if err != nil {
		return fmt.Errorf("load keyring: %w", err)
	}
	defer keys.Close()

	pool := db

	unlockSvc := unlock.New(pool, keys)

	wsaaSvc, err := wsaa.New(wsaa.Config{})
	if err != nil {
		return fmt.Errorf("create wsaa service: %w", err)
	}

	soapClient, err := soap.NewClient(soap.Config{})
	if err != nil {
		return fmt.Errorf("create soap client: %w", err)
	}

	consultant := &worker.FeCompConsultant{Soap: soapClient}
	deps := worker.Dependencies{
		Pool:                   pool,
		Operations:             issuance.NewOperationRepository(),
		Leases:                 issuance.NewLeaseRepository(),
		Acquire:                issuance.NewAcquireLeaseService(pool),
		Heartbeat:              issuance.NewHeartbeatLeaseService(pool),
		Recovery:               issuance.NewRecoverLeaseService(pool),
		Unlock:                 unlockSvc,
		WSAA:                   wsaaSvc,
		SOAP:                   soapClient,
		Authorize:              issuance.NewAuthorizeInvoiceService(pool),
		Reject:                 issuance.NewRejectInvoiceService(pool),
		Uncertain:              issuance.NewUncertainInvoiceService(pool),
		TransportFailed:        issuance.NewTransportFailedService(pool),
		Reconciliation:         issuance.NewReconciliationService(pool, unlockSvc, wsaaSvc, consultant),
		ReconciliationRequests: issuance.NewReconciliationRequestRepository(),
	}

	runnerCfg := worker.Config{
		Workers:           envInt("WORKER_COUNT", 1),
		PollInterval:      envDuration("WORKER_POLL_INTERVAL", 1*time.Second),
		HeartbeatInterval: envDuration("WORKER_HEARTBEAT_INTERVAL", 10*time.Second),
		RecoveryInterval:  envDuration("WORKER_RECOVERY_INTERVAL", 5*time.Second),
		LeaseExpiry:       envDuration("WORKER_LEASE_EXPIRY", 30*time.Second),
		BatchSize:         envInt("WORKER_BATCH_SIZE", 10),
		WorkerID:          envString("WORKER_ID", "worker"),
	}
	runner, err := worker.NewRunner(runnerCfg, deps)
	if err != nil {
		return fmt.Errorf("create runner: %w", err)
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	runCtx := runner.Start(ctx)
	logger.Info("worker started", "worker_instance_id", runner.WorkerInstanceID(), "process_epoch", runner.ProcessEpoch(), "workers", runnerCfg.Workers)

	select {
	case <-signals:
	case <-runCtx.Done():
	}
	logger.Info("worker stopping")
	runner.Stop()
	logger.Info("worker stopped")
	return nil
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func parseVersions(raw string) []uint32 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []uint32{1}
	}
	parts := strings.Split(raw, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			continue
		}
		out = append(out, uint32(n))
	}
	if len(out) == 0 {
		return []uint32{1}
	}
	return out
}
