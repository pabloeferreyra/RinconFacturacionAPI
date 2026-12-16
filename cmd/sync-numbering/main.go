package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

type options struct {
	tenantID        string
	credentialID    string
	arcaEnvironment string
	operatorID      string
	posNumber       int
	cbteType        int
}

func parseOptions(args []string) (options, error) {
	fs := flag.NewFlagSet("sync-numbering", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tenantID := fs.String("tenant-id", "", "tenant identifier")
	credentialID := fs.String("credential-id", "", "fiscal credential identifier")
	environment := fs.String("arca-environment", "", "ARCA environment: sandbox or production")
	operatorID := fs.String("operator-id", "", "operator identifier for the administrative access audit")
	posNumber := fs.Int("pos-number", 0, "point of sale number")
	cbteType := fs.Int("cbte-type", 0, "comprobante type")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	opts := options{
		tenantID:        strings.TrimSpace(*tenantID),
		credentialID:    strings.TrimSpace(*credentialID),
		arcaEnvironment: strings.TrimSpace(*environment),
		operatorID:      strings.TrimSpace(*operatorID),
		posNumber:       *posNumber,
		cbteType:        *cbteType,
	}
	if err := validateOptions(opts); err != nil {
		return options{}, err
	}
	return opts, nil
}

func validateOptions(opts options) error {
	if _, err := keyring.ParseUUID(opts.tenantID); err != nil {
		return fmt.Errorf("invalid tenant id: %w", err)
	}
	if _, err := keyring.ParseUUID(opts.credentialID); err != nil {
		return fmt.Errorf("invalid credential id: %w", err)
	}
	if _, err := keyring.ParseUUID(opts.operatorID); err != nil {
		return fmt.Errorf("invalid operator id")
	}
	env := wsaa.ARCAEnvironment(opts.arcaEnvironment)
	if !env.Valid() {
		return fmt.Errorf("invalid ARCA environment")
	}
	if opts.posNumber < 1 || opts.posNumber > 99998 {
		return fmt.Errorf("invalid point of sale number")
	}
	if opts.cbteType <= 0 {
		return fmt.Errorf("invalid comprobante type")
	}
	return nil
}

type credentialDetails struct {
	credentialID      string
	tenantID          string
	issuerCUIT        string
	arcaEnvironment   wsaa.ARCAEnvironment
	cryptoEnvironment string
	credentialVersion int64
	dekVersion        int64
	mkVersion         int64
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("sync-numbering failed", "error", err)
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

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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

	env := wsaa.ARCAEnvironment(opts.arcaEnvironment)
	details, err := verifyCredential(ctx, db, opts.tenantID, opts.credentialID, env)
	if err != nil {
		return err
	}
	if keys.Environment() != details.cryptoEnvironment {
		return fmt.Errorf("keyring environment does not match credential")
	}

	unlockSvc := unlock.New(db, keys)
	wsaaSvc, err := wsaa.New(wsaa.Config{})
	if err != nil {
		return fmt.Errorf("create wsaa service: %w", err)
	}
	soapClient, err := soap.NewClient(soap.Config{})
	if err != nil {
		return fmt.Errorf("create soap client: %w", err)
	}
	syncSvc, err := wsfev1.NewNumberSynchronizationService(db, soapClient)
	if err != nil {
		return fmt.Errorf("create number synchronization service: %w", err)
	}

	unlockReq := unlock.CredentialUnlockRequest{
		OperatorID:        opts.operatorID,
		TenantID:          details.tenantID,
		CredentialID:      opts.credentialID,
		IssuerCUIT:        details.issuerCUIT,
		ARCAEnvironment:   env,
		CryptoEnvironment: details.cryptoEnvironment,
		CredentialVersion: details.credentialVersion,
		DEKVersion:        details.dekVersion,
		MKVersion:         details.mkVersion,
	}
	material, err := unlockSvc.UnlockCredential(ctx, unlockReq)
	if err != nil {
		return fmt.Errorf("unlock fiscal credential: %w", err)
	}
	defer material.Destroy()

	if err := unlockSvc.ReauthorizeAdministrative(ctx, unlockReq); err != nil {
		return fmt.Errorf("reauthorize administrative access: %w", err)
	}
	ticket, err := wsaaSvc.Ticket(ctx, wsaa.Request{
		TenantID:          details.tenantID,
		CredentialID:      opts.credentialID,
		IssuerCUIT:        details.issuerCUIT,
		ARCAEnvironment:   env,
		CryptoEnvironment: details.cryptoEnvironment,
		Material:          material,
		Reauthorize: func(ctx context.Context) error {
			return unlockSvc.ReauthorizeAdministrative(ctx, unlockReq)
		},
	})
	if err != nil {
		return fmt.Errorf("obtain WSAA ticket: %w", err)
	}
	defer ticket.Clear()

	auth := soap.Auth{
		Token: string(ticket.Token),
		Sign:  string(ticket.Sign),
		Cuit:  details.issuerCUIT,
	}

	identity := issuance.NumberSequenceIdentity{
		IssuerCUIT:      details.issuerCUIT,
		ARCAEnvironment: env,
		PosNumber:       opts.posNumber,
		CbteType:        opts.cbteType,
	}

	result, err := syncSvc.Synchronize(ctx, identity, auth)
	if errors.Is(err, issuance.ErrNumberSequenceNotInitialized) {
		if result.ARCANumber < 0 {
			return fmt.Errorf("ARCA returned an invalid comprobante number")
		}
		tx, txErr := db.Begin(ctx)
		if txErr != nil {
			return fmt.Errorf("begin transaction: %w", txErr)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		sequence, initErr := issuance.NewNumberSequenceRepository().Initialize(ctx, tx, identity, result.ARCANumber)
		if initErr != nil {
			if errors.Is(initErr, issuance.ErrConflict) {
				// Another process initialized it; synchronize again.
				result, err = syncSvc.Synchronize(ctx, identity, auth)
				if err != nil {
					return fmt.Errorf("synchronize invoice number sequence: %w", err)
				}
			} else {
				return fmt.Errorf("initialize invoice number sequence: %w", initErr)
			}
		} else {
			result = wsfev1.NumberSynchronizationResult{
				ARCANumber:          result.ARCANumber,
				PreviousAuthorized:  0,
				ResultingAuthorized: sequence.LastAuthorized,
				Updated:             true,
				Inconsistent:        false,
			}
			if err := tx.Commit(ctx); err != nil {
				return fmt.Errorf("commit number sequence initialization: %w", err)
			}
		}
	} else if err != nil {
		if errors.Is(err, wsfev1.ErrNumberingInconsistent) {
			return fmt.Errorf("invoice number sequence is inconsistent with ARCA: local data requires operational intervention; ARCA reported %d", result.ARCANumber)
		}
		return fmt.Errorf("synchronize invoice number sequence: %w", err)
	}

	fmt.Printf("numbering synchronized: arca=%d previous=%d resulting=%d updated=%t\n",
		result.ARCANumber, result.PreviousAuthorized, result.ResultingAuthorized, result.Updated)
	return nil
}

func verifyCredential(ctx context.Context, db *pgxpool.Pool, tenantID, credentialID string, env wsaa.ARCAEnvironment) (credentialDetails, error) {
	details := credentialDetails{credentialID: credentialID}
	var state string
	var currentVersion *int64
	err := db.QueryRow(ctx, `SELECT c.tenant_id::text, t.cuit, c.arca_environment, c.crypto_environment, c.state, c.current_version
		FROM fiscal_credential c
		JOIN tenant t ON t.id = c.tenant_id
		WHERE c.id = $1::uuid`, credentialID).Scan(
		&details.tenantID, &details.issuerCUIT, &details.arcaEnvironment,
		&details.cryptoEnvironment, &state, &currentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return credentialDetails{}, issuance.ErrInvalidFiscalCredential
	}
	if err != nil {
		return credentialDetails{}, fmt.Errorf("read fiscal credential: %w", err)
	}
	if details.tenantID != tenantID {
		return credentialDetails{}, issuance.ErrInvalidFiscalCredential
	}
	if details.arcaEnvironment != env {
		return credentialDetails{}, issuance.ErrInvalidFiscalCredential
	}
	if state != "active" || currentVersion == nil {
		return credentialDetails{}, issuance.ErrInvalidFiscalCredential
	}
	details.credentialVersion = *currentVersion

	err = db.QueryRow(ctx, `SELECT dek_version FROM credential_version
		WHERE credential_id = $1::uuid AND version = $2`, credentialID, details.credentialVersion).Scan(&details.dekVersion)
	if err != nil {
		return credentialDetails{}, fmt.Errorf("read credential version: %w", err)
	}

	err = db.QueryRow(ctx, `SELECT mk_version FROM dek_wrapper
		WHERE credential_id = $1::uuid AND dek_version = $2 AND state = 'active'
		ORDER BY id LIMIT 1`, credentialID, details.dekVersion).Scan(&details.mkVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return credentialDetails{}, unlock.ErrWrapperUnavailable
	}
	if err != nil {
		return credentialDetails{}, fmt.Errorf("read dek wrapper: %w", err)
	}
	return details, nil
}

func lockActiveMK(ctx context.Context, db *pgxpool.Pool, cryptoEnvironment string, mkVersion int64) (pgx.Tx, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin transaction: %w", err)
	}
	var state string
	err = tx.QueryRow(ctx, `SELECT state FROM mk_lifecycle
		WHERE crypto_environment = $1 AND mk_version = $2
		FOR SHARE`, cryptoEnvironment, mkVersion).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = tx.Rollback(ctx)
		return nil, issuance.ErrMKUnavailable
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("read master key lifecycle: %w", err)
	}
	if state != "active" {
		_ = tx.Rollback(ctx)
		return nil, issuance.ErrMKUnavailable
	}
	return tx, nil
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
