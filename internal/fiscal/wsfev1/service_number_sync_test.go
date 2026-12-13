package wsfev1

import (
	"context"
	"testing"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

func TestNumberSyncParseRequestStruct(t *testing.T) {
	identity := issuance.NumberSequenceIdentity{
		IssuerCUIT:      "20123456789",
		ARCAEnvironment: wsaa.ARCAEnvironmentSandbox,
		PosNumber:       1,
		CbteType:        1,
	}
	req, err := parseSyncArgs([]any{NumberSynchronizationRequest{
		IssuerCUIT:  identity.IssuerCUIT,
		Environment: identity.ARCAEnvironment,
		PosNumber:   identity.PosNumber,
		CbteType:    identity.CbteType,
		Auth:        soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT},
	}})
	if err != nil {
		t.Fatal(err)
	}
	gotIdentity, auth, err := req.normalize()
	if err != nil {
		t.Fatal(err)
	}
	if gotIdentity != identity {
		t.Fatalf("identity = %+v; want %+v", gotIdentity, identity)
	}
	if auth.Token != "t" || auth.Sign != "s" || auth.Cuit != identity.IssuerCUIT {
		t.Fatalf("auth = %+v", auth)
	}
}

func TestNumberSyncParsePositional(t *testing.T) {
	identity := issuance.NumberSequenceIdentity{
		IssuerCUIT:      "20123456789",
		ARCAEnvironment: wsaa.ARCAEnvironmentSandbox,
		PosNumber:       2,
		CbteType:        6,
	}
	req, err := parseSyncArgs([]any{
		identity.IssuerCUIT,
		identity.ARCAEnvironment,
		identity.PosNumber,
		identity.CbteType,
		soap.Auth{Token: "t", Sign: "s", Cuit: identity.IssuerCUIT},
	})
	if err != nil {
		t.Fatal(err)
	}
	gotIdentity, _, err := req.normalize()
	if err != nil {
		t.Fatal(err)
	}
	if gotIdentity != identity {
		t.Fatalf("identity = %+v; want %+v", gotIdentity, identity)
	}
}

func TestNumberSyncValidateIdentity(t *testing.T) {
	if err := validateNumberSequenceIdentity(issuance.NumberSequenceIdentity{
		IssuerCUIT:      "20123456789",
		ARCAEnvironment: wsaa.ARCAEnvironmentSandbox,
		PosNumber:       1,
		CbteType:        1,
	}); err != nil {
		t.Fatalf("valid identity rejected: %v", err)
	}
	if err := validateNumberSequenceIdentity(issuance.NumberSequenceIdentity{
		IssuerCUIT:      "bad",
		ARCAEnvironment: wsaa.ARCAEnvironmentSandbox,
		PosNumber:       1,
		CbteType:        1,
	}); err == nil {
		t.Fatal("invalid identity accepted")
	}
}

func TestNumberSyncServiceNil(t *testing.T) {
	service := &NumberSynchronizationService{}
	if _, err := service.Synchronize(context.Background()); err == nil {
		t.Fatal("expected error for nil service dependencies")
	}
}
