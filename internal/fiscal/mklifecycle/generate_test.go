package mklifecycle

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestGenerateFileCreatesValidMK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rf-mk-production-v1")
	if err := GenerateFile(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 64 {
		t.Fatalf("file length = %d, want 64", len(data))
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).Match(data) {
		t.Fatalf("file content is not 64 lowercase hexadecimal characters")
	}
	decoded, err := hex.DecodeString(string(data))
	if err != nil || len(decoded) != 32 {
		t.Fatalf("decoded size = %d, err = %v; want 32 bytes", len(decoded), err)
	}
	allZero := true
	for _, b := range decoded {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("generated MK is all zero")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestGenerateFileRejectsOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rf-mk-production-v1")
	const existing = "existing content must remain"
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	err := GenerateFile(path)
	if !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("error = %v, want %v", err, ErrDestinationExists)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != existing {
		t.Fatal("existing file was modified")
	}
	if strings.Contains(err.Error(), existing) {
		t.Fatal("error exposed existing file content")
	}
}

func TestGenerateFileRejectsInvalidDestinations(t *testing.T) {
	dir := t.TempDir()
	worldWritable := filepath.Join(dir, "world")
	if err := os.Mkdir(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(worldWritable, 0o777)

	tests := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"blank", "   "},
		{"missing directory", filepath.Join(dir, "missing", "rf-mk-production-v1")},
		{"directory as file", dir},
		{"run secrets directory", "/run/secrets"},
		{"run secrets file", "/run/secrets/rf-mk-production-v1"},
	}
	if runtime.GOOS != "windows" {
		tests = append(tests, struct {
			name string
			path string
		}{"world writable directory", filepath.Join(worldWritable, "rf-mk-production-v1")})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := GenerateFile(tt.path)
			if !errors.Is(err, ErrInvalidDestination) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidDestination)
			}
		})
	}
}

func TestGenerateFileRandomFailureLeavesNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rf-mk-production-v1")
	err := generateFile(path, failingReader{})
	if !errors.Is(err, ErrRandomSourceFailure) {
		t.Fatalf("error = %v, want %v", err, ErrRandomSourceFailure)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("file exists after failure: %v", statErr)
	}
}

func TestGenerateFileDoesNotWritePartialFileOnZeroMaterial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rf-mk-production-v1")
	err := generateFile(path, bytes.NewReader(make([]byte, 32)))
	if !errors.Is(err, ErrRandomSourceFailure) {
		t.Fatalf("error = %v, want %v", err, ErrRandomSourceFailure)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("file exists after failure: %v", statErr)
	}
}
