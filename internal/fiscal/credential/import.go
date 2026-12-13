package credential

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
)

// Import validates a certificate and a private key received as PEM or DER,
// normalizes the key to PKCS#8, and returns the material ready to be encoded.
// It accepts exactly one PEM block per input and rejects encrypted keys.
func Import(certificate, privateKey []byte, expected Expected, options Options) (*Material, error) {
	if len(certificate) > MaxEnvelopeSize {
		return nil, newError(KindOversized, "certificate")
	}
	if len(privateKey) > MaxEnvelopeSize {
		return nil, newError(KindOversized, "private_key")
	}
	certificateDER, err := parseCertificateInput(certificate)
	if err != nil {
		return nil, err
	}
	privateKeyDER, err := parsePrivateKeyInput(privateKey)
	if err != nil {
		return nil, err
	}
	return newMaterial(certificateDER, privateKeyDER, expected, options)
}

func parseCertificateInput(input []byte) ([]byte, error) {
	block, isPEM, err := decodePEM(input, "certificate", KindMalformedPEM, KindMultipleCertificates)
	if err != nil {
		return nil, err
	}
	var der []byte
	if isPEM {
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, newError(KindMalformedPEM, "certificate")
		}
		der = block.Bytes
	} else {
		der = input
	}
	if len(der) == 0 {
		return nil, newError(KindMalformedCertificate, "certificate")
	}
	if len(der) > MaxCertificateDERSize {
		return nil, newError(KindOversized, "certificate")
	}
	return append([]byte(nil), der...), nil
}

func parsePrivateKeyInput(input []byte) ([]byte, error) {
	block, isPEM, err := decodePEM(input, "private_key", KindMalformedPEM, KindMalformedPEM)
	if err != nil {
		return nil, err
	}
	var der []byte
	if isPEM {
		if len(block.Headers) != 0 {
			return nil, newError(KindEncryptedPrivateKey, "private_key")
		}
		switch block.Type {
		case "ENCRYPTED PRIVATE KEY":
			return nil, newError(KindEncryptedPrivateKey, "private_key")
		case "PRIVATE KEY", "RSA PRIVATE KEY":
			der = block.Bytes
		default:
			return nil, newError(KindMalformedPEM, "private_key")
		}
	} else {
		der = input
	}
	if len(der) == 0 {
		return nil, newError(KindMalformedPrivateKey, "private_key")
	}
	if len(der) > MaxPrivateKeyDERSize {
		return nil, newError(KindOversized, "private_key")
	}
	return normalizePrivateKey(der)
}

func normalizePrivateKey(der []byte) ([]byte, error) {
	if parsed, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if _, ok := parsed.(*rsa.PrivateKey); !ok {
			return nil, newError(KindUnsupportedKeyType, "private_key")
		}
		return append([]byte(nil), der...), nil
	}
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, newError(KindMalformedPrivateKey, "private_key")
	}
	normalized, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, newError(KindMalformedPrivateKey, "private_key")
	}
	return normalized, nil
}

// decodePEM returns a PEM block when the input is PEM. It rejects leading text,
// multiple blocks, and malformed armor. When the input is not PEM it returns
// isPEM false and the caller treats the bytes as DER.
func decodePEM(input []byte, field string, invalidKind, multipleKind Kind) (*pem.Block, bool, error) {
	trimmed := bytes.TrimSpace(input)
	begin := bytes.Index(trimmed, []byte("-----BEGIN "))
	if begin < 0 {
		if bytes.Contains(trimmed, []byte("-----")) {
			return nil, false, newError(invalidKind, field)
		}
		return nil, false, nil
	}
	if begin != 0 {
		return nil, false, newError(invalidKind, field)
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, false, newError(invalidKind, field)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, false, newError(multipleKind, field)
	}
	return block, true, nil
}
