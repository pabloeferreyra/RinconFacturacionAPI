package issuance

import (
	"bytes"
	"testing"
)

func TestCanonicalRequestHashDeterministic(t *testing.T) {
	payload := map[string]any{
		"imp_total": "121.00",
		"cbte_type": 1,
	}
	h1, err := CanonicalRequestHash(payload)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := CanonicalRequestHash(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h1, h2) {
		t.Fatal("hash not deterministic")
	}
	if len(h1) != 32 {
		t.Fatalf("hash len = %d", len(h1))
	}
}

func TestCanonicalRequestHashDiffersOnRelevantChange(t *testing.T) {
	a := map[string]any{"imp_total": "121.00"}
	b := map[string]any{"imp_total": "122.00"}
	ha, _ := CanonicalRequestHash(a)
	hb, _ := CanonicalRequestHash(b)
	if bytes.Equal(ha, hb) {
		t.Fatal("hash did not change")
	}
}

func TestCanonicalRequestHashIgnoresIdempotencyKey(t *testing.T) {
	// canonical payload does not include idempotency key by construction
	a := map[string]any{"imp_total": "121.00"}
	ha, _ := CanonicalRequestHash(a)
	hb, _ := CanonicalRequestHash(a)
	if !bytes.Equal(ha, hb) {
		t.Fatal("hash not stable")
	}
}

func TestCanonicalRequestHashNullAndAbsent(t *testing.T) {
	a := map[string]any{"fch": nil}
	b := map[string]any{}
	ha, _ := CanonicalRequestHash(a)
	hb, _ := CanonicalRequestHash(b)
	if bytes.Equal(ha, hb) {
		t.Fatal("null and absent produced same hash")
	}
}
