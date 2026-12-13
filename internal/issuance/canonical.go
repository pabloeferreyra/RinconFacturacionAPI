package issuance

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// CanonicalRequestHash computes the 32-byte SHA-256 hash of the canonical JSON
// representation of a fiscal request payload. The caller must pass a value whose
// JSON marshaling is deterministic for equal inputs.
func CanonicalRequestHash(payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical request: %w", err)
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}
