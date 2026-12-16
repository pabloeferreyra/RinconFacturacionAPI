package main

import (
	"testing"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
)

func TestParseOptionsValid(t *testing.T) {
	opts, err := parseOptions([]string{
		"-tenant-id", "11111111-1111-4111-8111-111111111111",
		"-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b",
		"-operator-id", "44444444-4444-4444-8444-444444444444",
		"-arca-environment", "sandbox",
		"-pos-number", "1",
		"-cbte-type", "1",
	})
	if err != nil {
		t.Fatalf("parseOptions: %v", err)
	}
	if opts.arcaEnvironment != string(wsaa.ARCAEnvironmentSandbox) {
		t.Fatalf("environment = %q", opts.arcaEnvironment)
	}
}

func TestParseOptionsInvalid(t *testing.T) {
	cases := [][]string{
		{},
		{"-tenant-id", "bad", "-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "sandbox", "-pos-number", "1", "-cbte-type", "1"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "bad", "-pos-number", "1", "-cbte-type", "1"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b", "-operator-id", "bad", "-arca-environment", "sandbox", "-pos-number", "1", "-cbte-type", "1"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "sandbox", "-pos-number", "0", "-cbte-type", "1"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-credential-id", "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "sandbox", "-pos-number", "1", "-cbte-type", "0"},
	}
	for _, args := range cases {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("expected error for %v", args)
		}
	}
}
