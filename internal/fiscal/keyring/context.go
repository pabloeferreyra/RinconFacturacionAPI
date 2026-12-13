package keyring

import (
	"encoding/binary"
	"encoding/hex"
)

const (
	// ContextSchema is the only canonical context schema approved by revision 2.6.3.
	ContextSchema byte = 0x01

	SaltSize  = 32
	KeySize   = 32
	NonceSize = 12
	TagSize   = 16

	MinVersion uint32 = 1
	MaxVersion uint32 = ^uint32(0)
)

// ValidateEnvironment applies the database and context rules for the crypto
// environment. It never echoes the rejected value.
func ValidateEnvironment(value string) error {
	if len(value) < 1 || len(value) > 16 {
		return ErrInvalidEnvironment
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return ErrInvalidEnvironment
	}
	return nil
}

// ParseUUID returns the 16 RFC 4122 bytes of a canonical UUID string. It rejects
// any other representation. The nil UUID is not a valid credential identity.
func ParseUUID(value string) ([16]byte, error) {
	var out [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return out, ErrInvalidUUID
	}
	segments := []struct {
		dst  []byte
		text string
	}{
		{out[0:4], value[0:8]},
		{out[4:6], value[9:13]},
		{out[6:8], value[14:18]},
		{out[8:10], value[19:23]},
		{out[10:16], value[24:36]},
	}
	for _, segment := range segments {
		if _, err := hex.Decode(segment.dst, []byte(segment.text)); err != nil {
			return [16]byte{}, ErrInvalidUUID
		}
	}
	for _, b := range out {
		if b != 0 {
			return out, nil
		}
	}
	return [16]byte{}, ErrInvalidUUID
}

func validateVersion(version uint32) error {
	if version < MinVersion {
		return ErrInvalidVersion
	}
	return nil
}

// KEKContext returns the exact canonical `kek` context:
// 01 | len(env) | env | 03 "kek" | mk_version.
func KEKContext(environment string, mkVersion uint32) ([]byte, error) {
	if err := ValidateEnvironment(environment); err != nil {
		return nil, err
	}
	if err := validateVersion(mkVersion); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 10+len(environment))
	out = append(out, ContextSchema, byte(len(environment)))
	out = append(out, environment...)
	out = append(out, 3, 'k', 'e', 'k')
	out = binary.BigEndian.AppendUint32(out, mkVersion)
	return out, nil
}

// DEKWrapContext returns the exact canonical `dek-wrap` context:
// 01 | len(env) | env | 08 "dek-wrap" | credential_id | dek_version | mk_version.
func DEKWrapContext(environment, credentialID string, dekVersion, mkVersion uint32) ([]byte, error) {
	if err := ValidateEnvironment(environment); err != nil {
		return nil, err
	}
	if err := validateVersion(dekVersion); err != nil {
		return nil, err
	}
	if err := validateVersion(mkVersion); err != nil {
		return nil, err
	}
	credential, err := ParseUUID(credentialID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 35+len(environment))
	out = append(out, ContextSchema, byte(len(environment)))
	out = append(out, environment...)
	out = append(out, 8, 'd', 'e', 'k', '-', 'w', 'r', 'a', 'p')
	out = append(out, credential[:]...)
	out = binary.BigEndian.AppendUint32(out, dekVersion)
	out = binary.BigEndian.AppendUint32(out, mkVersion)
	return out, nil
}

// CredentialContentContext returns the exact canonical `credential-content`
// context:
// 01 | len(env) | env | 18 "credential-content" | credential_id | dek_version.
func CredentialContentContext(environment, credentialID string, dekVersion uint32) ([]byte, error) {
	if err := ValidateEnvironment(environment); err != nil {
		return nil, err
	}
	if err := validateVersion(dekVersion); err != nil {
		return nil, err
	}
	credential, err := ParseUUID(credentialID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 41+len(environment))
	out = append(out, ContextSchema, byte(len(environment)))
	out = append(out, environment...)
	out = append(out, 18)
	out = append(out, "credential-content"...)
	out = append(out, credential[:]...)
	out = binary.BigEndian.AppendUint32(out, dekVersion)
	return out, nil
}

// AAD appends the tenant UUID bytes to the canonical context. The context bytes
// are never modified and the tenant is never embedded in ctx_bytes.
func AAD(contextBytes []byte, tenantID string) ([]byte, error) {
	if len(contextBytes) == 0 {
		return nil, ErrInvalidContext
	}
	tenant, err := ParseUUID(tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(contextBytes)+len(tenant))
	copy(out, contextBytes)
	copy(out[len(contextBytes):], tenant[:])
	return out, nil
}
