package credential

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
)

const maxJSONDepth = 8

var envelopeFields = map[string]struct{}{
	"format":                {},
	"version":               {},
	"certificate_der":       {},
	"private_key_pkcs8_der": {},
}

// Decode parses, validates, and loads a plaintext envelope. The caller must
// decrypt the stored ciphertext with the approved primitives first. Decode
// never reads PostgreSQL, MK, or DEK material.
func Decode(data []byte, expected Expected, options Options) (*Material, error) {
	if len(data) > MaxEnvelopeSize {
		return nil, newError(KindOversized, "envelope")
	}
	if err := validateEnvelopeJSON(data); err != nil {
		return nil, err
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, newError(KindMalformedJSON, "envelope")
	}
	for _, name := range []string{"format", "version", "certificate_der", "private_key_pkcs8_der"} {
		if _, ok := raw[name]; !ok {
			return nil, newError(KindMissingField, name)
		}
	}
	for name := range raw {
		if _, ok := envelopeFields[name]; !ok {
			return nil, newError(KindUnknownField, "envelope")
		}
	}

	var value envelope
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, newError(KindMalformedJSON, "envelope")
	}
	if value.Format != FormatName {
		return nil, newError(KindInvalidFormat, "format")
	}
	if value.Version != FormatVersion {
		return nil, newError(KindUnsupportedVersion, "version")
	}

	certificateDER, err := decodeBase64Field(value.CertificateDER, MaxCertificateDERSize, "certificate_der")
	if err != nil {
		return nil, err
	}
	privateKeyDER, err := decodeBase64Field(value.PrivateKeyPKCS8DER, MaxPrivateKeyDERSize, "private_key_pkcs8_der")
	if err != nil {
		return nil, err
	}
	return newMaterial(certificateDER, privateKeyDER, expected, options)
}

func decodeBase64Field(value string, limit int, field string) ([]byte, error) {
	if value == "" {
		return nil, newError(KindMalformedBase64, field)
	}
	if len(value) > base64.StdEncoding.EncodedLen(limit) {
		return nil, newError(KindOversized, field)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, newError(KindMalformedBase64, field)
	}
	if len(decoded) == 0 || len(decoded) > limit {
		return nil, newError(KindOversized, field)
	}
	if base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, newError(KindMalformedBase64, field)
	}
	return decoded, nil
}

// validateEnvelopeJSON rejects malformed JSON, duplicate keys, and trailing
// content before any field is interpreted.
func validateEnvelopeJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	token, err := decoder.Token()
	if err != nil {
		return newError(KindMalformedJSON, "envelope")
	}
	if token != json.Delim('{') {
		return newError(KindMalformedJSON, "envelope")
	}
	if err := scanObject(decoder, 1); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return newError(KindMalformedJSON, "envelope")
	}
	return nil
}

func scanObject(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return newError(KindMalformedJSON, "envelope")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return newError(KindMalformedJSON, "envelope")
		}
		key, ok := keyToken.(string)
		if !ok {
			return newError(KindMalformedJSON, "envelope")
		}
		if _, duplicate := seen[key]; duplicate {
			return newError(KindDuplicateField, "envelope")
		}
		seen[key] = struct{}{}
		if err := scanValue(decoder, depth); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return newError(KindMalformedJSON, "envelope")
	}
	return nil
}

func scanValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return newError(KindMalformedJSON, "envelope")
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		return scanObject(decoder, depth+1)
	case '[':
		if depth+1 > maxJSONDepth {
			return newError(KindMalformedJSON, "envelope")
		}
		for decoder.More() {
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return newError(KindMalformedJSON, "envelope")
		}
		return nil
	default:
		return newError(KindMalformedJSON, "envelope")
	}
}
