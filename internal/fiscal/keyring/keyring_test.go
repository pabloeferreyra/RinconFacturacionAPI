package keyring

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeSecret(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAndWithKey(t *testing.T) {
	dir := t.TempDir()
	first := "0101010101010101010101010101010101010101010101010101010101010101"
	second := "0202020202020202020202020202020202020202020202020202020202020202"
	writeSecret(t, dir, SecretName("prod", 1), first+"\n")
	writeSecret(t, dir, SecretName("prod", 2), second)
	writeSecret(t, dir, "unlisted", "ignored")

	provider, err := Load(Config{Directory: dir, Environment: "prod", Versions: []uint32{2, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if provider.Environment() != "prod" {
		t.Fatalf("environment = %q", provider.Environment())
	}
	versions := provider.Versions()
	if len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
		t.Fatalf("versions = %v", versions)
	}
	var got []byte
	if err := provider.WithKey(1, func(key []byte) error {
		got = append([]byte(nil), key...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString(first)
	if !bytes.Equal(got, want) {
		t.Fatalf("key = %x", got)
	}
	if err := provider.WithKey(9, func([]byte) error { return nil }); !errors.Is(err, ErrMKNotFound) {
		t.Fatalf("missing version: %v", err)
	}
	provider.Close()
	if err := provider.WithKey(1, func([]byte) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed provider: %v", err)
	}
}

func TestLoadRejectsInvalidSecrets(t *testing.T) {
	const valid = "0101010101010101010101010101010101010101010101010101010101010101"
	tests := []struct {
		name    string
		content string
		want    error
	}{
		{"empty", "", ErrSecretLength},
		{"short", valid[:62], ErrSecretLength},
		{"long", valid + "00\n", ErrSecretLength},
		{"uppercase", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ErrSecretInvalid},
		{"non-hex", "zz" + valid[2:], ErrSecretInvalid},
		{"space", valid[:32] + " " + valid[33:], ErrSecretInvalid},
		{"carriage return", valid + "\r", ErrSecretInvalid},
		{"all zero", "0000000000000000000000000000000000000000000000000000000000000000", ErrSecretInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSecret(t, dir, SecretName("prod", 1), tt.content)
			_, err := Load(Config{Directory: dir, Environment: "prod", Versions: []uint32{1}})
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if err != nil && bytes.Contains([]byte(err.Error()), []byte(valid)) {
				t.Fatal("error exposed secret material")
			}
		})
	}
}

func TestLoadMissingAndDuplicate(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(Config{Directory: dir, Environment: "prod", Versions: []uint32{1}})
	if !errors.Is(err, ErrSecretMissing) {
		t.Fatalf("missing secret: %v", err)
	}
	writeSecret(t, dir, SecretName("prod", 1), "0101010101010101010101010101010101010101010101010101010101010101")
	_, err = Load(Config{Directory: dir, Environment: "prod", Versions: []uint32{1, 1}})
	if !errors.Is(err, ErrSecretDuplicate) {
		t.Fatalf("duplicate version: %v", err)
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	if _, err := Load(Config{Directory: "", Environment: "prod", Versions: []uint32{1}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty directory: %v", err)
	}
	if _, err := Load(Config{Directory: t.TempDir(), Environment: "Prod", Versions: []uint32{1}}); !errors.Is(err, ErrInvalidEnvironment) {
		t.Fatalf("invalid environment: %v", err)
	}
	if _, err := Load(Config{Directory: t.TempDir(), Environment: "prod"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty versions: %v", err)
	}
	if _, err := Load(Config{Directory: t.TempDir(), Environment: "prod", Versions: []uint32{0}}); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("zero version: %v", err)
	}
}
