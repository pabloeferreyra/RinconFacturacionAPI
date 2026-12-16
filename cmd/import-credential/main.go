package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/provisioning"
)

type options struct {
	tenantID        string
	arcaEnvironment string
	file            string
	cuit            string
	operatorID      string
}

func parseOptions(args []string) (options, error) {
	fs := flag.NewFlagSet("import-credential", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tenantID := fs.String("tenant-id", "", "tenant identifier")
	environment := fs.String("arca-environment", "", "ARCA environment: homologacion or produccion")
	file := fs.String("file", "", "path to the credential JSON envelope")
	cuit := fs.String("cuit", "", "expected issuer CUIT; defaults to the tenant CUIT")
	operatorID := fs.String("operator-id", "", "operator identifier for the audit event")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	opts := options{
		tenantID:        strings.TrimSpace(*tenantID),
		arcaEnvironment: strings.TrimSpace(*environment),
		file:            strings.TrimSpace(*file),
		cuit:            strings.TrimSpace(*cuit),
		operatorID:      strings.TrimSpace(*operatorID),
	}
	if err := validateOptions(opts); err != nil {
		return options{}, err
	}
	return opts, nil
}

func validateOptions(opts options) error {
	if _, err := keyring.ParseUUID(opts.tenantID); err != nil {
		return fmt.Errorf("invalid tenant id")
	}
	if _, err := keyring.ParseUUID(opts.operatorID); err != nil {
		return fmt.Errorf("invalid operator id")
	}
	if _, err := provisioning.ParseARCAEnvironment(opts.arcaEnvironment); err != nil {
		return fmt.Errorf("invalid ARCA environment")
	}
	if opts.file == "" {
		return fmt.Errorf("credential file is required")
	}
	if opts.cuit != "" && !validCUIT(opts.cuit) {
		return fmt.Errorf("invalid expected CUIT")
	}
	return nil
}

func validCUIT(value string) bool {
	if len(value) != 11 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("credential import failed", "error", err)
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

	envelope, err := readEnvelope(opts.file)
	if err != nil {
		return err
	}
	defer keyring.Zero(envelope)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("initialize PostgreSQL: %w", err)
	}
	defer db.Close()

	keys, err := keyring.Load(keyring.Config{
		Directory:   envString("MK_SECRET_DIR", "/run/secrets"),
		Environment: envString("CRYPTO_ENVIRONMENT", "production"),
		Versions:    parseVersions(os.Getenv("MK_VERSIONS")),
	})
	if err != nil {
		return fmt.Errorf("load keyring: %w", err)
	}
	defer keys.Close()

	service := provisioning.New(db, keys)
	result, err := service.Provision(ctx, provisioning.Request{
		TenantID:        opts.tenantID,
		ARCAEnvironment: opts.arcaEnvironment,
		ExpectedCUIT:    opts.cuit,
		OperatorID:      opts.operatorID,
		Envelope:        envelope,
	})
	if err != nil {
		return err
	}

	fmt.Printf("credential imported: tenant=%s credential=%s arca_environment=%s crypto_environment=%s version=%d dek_version=%d mk_version=%d\n",
		result.TenantID, result.CredentialID, result.ARCAEnvironment,
		result.CryptoEnvironment, result.CredentialVersion, result.DEKVersion, result.MKVersion)
	return nil
}

func readEnvelope(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open credential file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("credential file is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > credential.MaxEnvelopeSize {
		return nil, fmt.Errorf("credential file has an invalid size")
	}
	data, err := io.ReadAll(io.LimitReader(file, credential.MaxEnvelopeSize+1))
	if err != nil {
		return nil, fmt.Errorf("read credential file: %w", err)
	}
	if len(data) == 0 || len(data) > credential.MaxEnvelopeSize {
		keyring.Zero(data)
		return nil, fmt.Errorf("credential file has an invalid size")
	}
	return data, nil
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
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
