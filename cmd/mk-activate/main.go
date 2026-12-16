package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/mklifecycle"
)

type options struct {
	version    uint32
	operatorID string
}

func parseOptions(args []string) (options, error) {
	fs := flag.NewFlagSet("mk-activate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	version := fs.Uint64("version", 0, "MK version to register and activate")
	operatorID := fs.String("operator-id", "", "active operator identifier for the audit event")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments")
	}
	if *version < uint64(keyring.MinVersion) || *version > uint64(keyring.MaxVersion) {
		return options{}, fmt.Errorf("invalid MK version")
	}
	opts := options{
		version:    uint32(*version),
		operatorID: strings.TrimSpace(*operatorID),
	}
	if _, err := keyring.ParseUUID(opts.operatorID); err != nil {
		return options{}, fmt.Errorf("invalid operator id")
	}
	return opts, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("MK activation failed", "error", err)
		os.Exit(1)
	}
}

func run(args []string, logger *slog.Logger) error {
	opts, err := parseOptions(args)
	if err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	logger = config.NewLogger(cfg)
	slog.SetDefault(logger)

	versions, err := parseVersions(os.Getenv("MK_VERSIONS"))
	if err != nil {
		return err
	}
	versionFound := false
	for _, version := range versions {
		if version == opts.version {
			versionFound = true
			break
		}
	}
	if !versionFound {
		return fmt.Errorf("requested MK version is not configured in MK_VERSIONS")
	}
	keyringConfig := keyring.Config{
		Directory:   envString("MK_SECRET_DIR", "/run/secrets"),
		Environment: envString("CRYPTO_ENVIRONMENT", "production"),
		Versions:    versions,
	}

	keys, err := keyring.Load(keyringConfig)
	if err != nil {
		return fmt.Errorf("load keyring: %w", err)
	}
	defer keys.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("initialize PostgreSQL: %w", err)
	}
	defer db.Close()

	service := mklifecycle.New(db, keys)
	result, err := service.Activate(ctx, mklifecycle.Request{
		CryptoEnvironment: keyringConfig.Environment,
		MKVersion:         opts.version,
		OperatorID:        opts.operatorID,
	})
	if err != nil {
		return err
	}
	fmt.Printf("MK activation completed: crypto_environment=%s version=%d state=%s created=%t\n",
		result.CryptoEnvironment, result.MKVersion, result.State, result.Created)
	return nil
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func parseVersions(raw string) ([]uint32, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []uint32{1}, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil || n < uint64(keyring.MinVersion) {
			return nil, fmt.Errorf("invalid MK_VERSIONS configuration")
		}
		out = append(out, uint32(n))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("invalid MK_VERSIONS configuration")
	}
	return out, nil
}
