package keyring

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

const testCredentialID = "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b"

func TestDEKWrapContextVector(t *testing.T) {
	got, err := DEKWrapContext("prod", testCredentialID, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("010470726f640864656b2d77726170" +
		"3f2b9c1e4a5d4e8f9b6a0c1d2e3f4a5b" +
		"0000000300000001")
	if !bytes.Equal(got, want) {
		t.Fatalf("context = %x, want %x", got, want)
	}
	if len(got) != 39 {
		t.Fatalf("length = %d, want 39", len(got))
	}
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != "40a7206274f4166959a64fe2e2422f1d7d47047fbd6dd540acf5022023bfced8" {
		t.Fatalf("sha256 = %x", sum)
	}
}

func TestCanonicalContextLengths(t *testing.T) {
	kek, err := KEKContext("prod", 1)
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := DEKWrapContext("prod", testCredentialID, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	content, err := CredentialContentContext("prod", testCredentialID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(kek) != 14 || len(wrap) != 39 || len(content) != 45 {
		t.Fatalf("lengths = %d/%d/%d, want 14/39/45", len(kek), len(wrap), len(content))
	}
	if content[len(content)-4] != 0 || content[len(content)-3] != 0 ||
		content[len(content)-2] != 0 || content[len(content)-1] != 3 {
		t.Fatalf("content does not end with big-endian dek_version: %x", content)
	}
	if bytes.Contains(content, []byte("kek")) {
		t.Fatal("credential-content must not contain the kek purpose")
	}
}

func TestContextRejectsInvalidInput(t *testing.T) {
	invalidEnvironments := []string{"", "Prod", "prod_", "abcdefghijklmnopq", "a b"}
	for _, environment := range invalidEnvironments {
		if _, err := KEKContext(environment, 1); !errors.Is(err, ErrInvalidEnvironment) {
			t.Fatalf("environment %q: error = %v", environment, err)
		}
	}
	if _, err := KEKContext("prod", 0); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("zero version: %v", err)
	}
	if _, err := DEKWrapContext("prod", "00000000-0000-0000-0000-000000000000", 1, 1); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("nil UUID: %v", err)
	}
	if _, err := DEKWrapContext("prod", "3f2b9c1e4a5d4e8f9b6a0c1d2e3f4a5b", 1, 1); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("unseparated UUID: %v", err)
	}
	if _, err := CredentialContentContext("prod", testCredentialID, 0); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("zero DEK version: %v", err)
	}
}

func TestAADAppendsTenantBytes(t *testing.T) {
	contextBytes, err := DEKWrapContext("prod", testCredentialID, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), contextBytes...)
	aad, err := AAD(contextBytes, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if len(aad) != len(contextBytes)+16 {
		t.Fatalf("AAD length = %d", len(aad))
	}
	if !bytes.Equal(contextBytes, before) {
		t.Fatal("AAD modified the context")
	}
	wantTenant, _ := hex.DecodeString("11111111111141118111111111111111")
	if !bytes.Equal(aad[len(aad)-16:], wantTenant) {
		t.Fatalf("tenant bytes = %x", aad[len(aad)-16:])
	}
	if _, err := AAD(nil, "11111111-1111-4111-8111-111111111111"); !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("empty context: %v", err)
	}
	if _, err := AAD(contextBytes, "not-a-uuid"); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("bad tenant: %v", err)
	}
}

func TestParseUUID(t *testing.T) {
	got, err := ParseUUID(testCredentialID)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("3f2b9c1e4a5d4e8f9b6a0c1d2e3f4a5b")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("bytes = %x", got)
	}
}
