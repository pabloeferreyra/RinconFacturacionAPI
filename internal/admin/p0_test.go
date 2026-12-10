package admin

import (
	"bytes"
	"testing"
)

func TestRandomTokenHashConsistency(t *testing.T) {
	raw, hash, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash, hashToken(raw)) {
		t.Fatal("generated hash does not match hashToken")
	}
	if bytes.Equal(hash, hashToken(raw+"x")) {
		t.Fatal("modified token was accepted")
	}
}

func TestCSRFHashConsistency(t *testing.T) {
	raw, hash, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash, sha256Hash([]byte(raw))) {
		t.Fatal("CSRF hash does not match canonical hash")
	}
}
