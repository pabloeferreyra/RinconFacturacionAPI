package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
)

func TestParseOptions(t *testing.T) {
	valid := []string{
		"-tenant-id", "11111111-1111-4111-8111-111111111111",
		"-operator-id", "44444444-4444-4444-8444-444444444444",
		"-arca-environment", "homologacion",
		"-file", "credential.json",
	}
	opts, err := parseOptions(valid)
	if err != nil {
		t.Fatal(err)
	}
	if opts.arcaEnvironment != "homologacion" || opts.file != "credential.json" {
		t.Fatalf("options = %+v", opts)
	}

	tests := [][]string{
		{"-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "homologacion", "-file", "x"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-arca-environment", "homologacion", "-file", "x"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "staging", "-file", "x"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "homologacion"},
		{"-tenant-id", "11111111-1111-4111-8111-111111111111", "-operator-id", "44444444-4444-4444-8444-444444444444", "-arca-environment", "homologacion", "-file", "x", "-cuit", "123"},
	}
	for _, args := range tests {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("parseOptions(%v) accepted invalid options", args)
		}
	}
}

func TestReadEnvelope(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "credential.json")
	if err := os.WriteFile(valid, []byte(`{"format":"arca-fiscal-credential"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readEnvelope(valid)
	if err != nil || len(data) == 0 {
		t.Fatalf("readEnvelope() = %q, %v", data, err)
	}

	if _, err := readEnvelope(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("readEnvelope accepted a missing file")
	}
	if _, err := readEnvelope(dir); err == nil {
		t.Fatal("readEnvelope accepted a directory")
	}

	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnvelope(empty); err == nil {
		t.Fatal("readEnvelope accepted an empty file")
	}

	large := filepath.Join(dir, "large.json")
	if err := os.WriteFile(large, []byte(strings.Repeat("a", credential.MaxEnvelopeSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnvelope(large); err == nil {
		t.Fatal("readEnvelope accepted an oversized file")
	}
}
