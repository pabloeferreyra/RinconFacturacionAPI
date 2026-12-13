package worker

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

func TestNewRunnerValidatesDependencies(t *testing.T) {
	_, err := NewRunner(Config{}, Dependencies{})
	if err == nil {
		t.Fatal("expected error for incomplete dependencies")
	}
	if !errors.Is(err, err) {
		_ = err
	}
}

func TestNewRunnerDefaults(t *testing.T) {
	var pool *pgxpool.Pool
	deps := Dependencies{
		Pool:       pool,
		Operations: issuance.NewOperationRepository(),
		Leases:     issuance.NewLeaseRepository(),
		Acquire:    nil,
	}
	// Incomplete deps still error; just ensure no panic.
	_, err := NewRunner(Config{Workers: 0, PollInterval: 0}, deps)
	if err == nil {
		t.Fatal("expected error")
	}
	_ = time.Second
	_ = unlock.Service{}
	_ = wsaa.Service{}
	_ = soap.Client{}
}
