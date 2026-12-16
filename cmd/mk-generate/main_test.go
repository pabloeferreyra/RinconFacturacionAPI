package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGeneratesFileWithoutPrintingSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rf-mk-production-v1")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-file", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 64 {
		t.Fatalf("file length = %d, want 64", len(data))
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stdout.String(), string(data)) {
		t.Fatal("stdout exposed MK material")
	}
	if !strings.Contains(stdout.String(), path) {
		t.Fatalf("stdout does not report destination: %q", stdout.String())
	}
}

func TestRunRejectsMissingAndExistingDestination(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(nil, &stdout, &stderr); err == nil {
		t.Fatal("missing destination accepted")
	}
	path := filepath.Join(t.TempDir(), "rf-mk-production-v1")
	const existing = "old-secret-like-content"
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"-file", path}, &stdout, &stderr)
	if err == nil {
		t.Fatal("existing destination accepted")
	}
	if strings.Contains(err.Error(), existing) || strings.Contains(stdout.String(), existing) {
		t.Fatal("output exposed existing file content")
	}
}
