package credential

import (
	"crypto/rsa"
	"crypto/x509"
	"strings"
)

// newMaterial applies every structural and cryptographic validation and takes
// ownership of the DER buffers.
func newMaterial(certificateDER, privateKeyDER []byte, expected Expected, options Options) (*Material, error) {
	if len(certificateDER) > MaxCertificateDERSize {
		return nil, newError(KindOversized, "certificate")
	}
	if len(privateKeyDER) > MaxPrivateKeyDERSize {
		return nil, newError(KindOversized, "private_key")
	}

	certificateDER = append([]byte(nil), certificateDER...)
	privateKeyDER = append([]byte(nil), privateKeyDER...)

	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, newError(KindMalformedCertificate, "certificate")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(privateKeyDER)
	if err != nil {
		return nil, newError(KindMalformedPrivateKey, "private_key")
	}
	key, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, newError(KindUnsupportedKeyType, "private_key")
	}
	bits := key.N.BitLen()
	if bits < MinRSABits {
		return nil, newError(KindWeakKey, "private_key")
	}
	if bits > MaxRSABits {
		return nil, newError(KindKeyTooLarge, "private_key")
	}
	if err := key.Validate(); err != nil {
		return nil, newError(KindMalformedPrivateKey, "private_key")
	}

	if certificate.IsCA {
		return nil, newError(KindCertificateIsCA, "certificate")
	}
	if certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, newError(KindCertificateNotForSigning, "certificate")
	}

	now := options.now()
	if certificate.NotBefore.After(now.Add(options.clockSkew())) {
		return nil, newError(KindCertificateNotYetValid, "certificate")
	}
	if !now.Before(certificate.NotAfter) {
		return nil, newError(KindCertificateExpired, "certificate")
	}

	publicKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, newError(KindUnsupportedKeyType, "certificate")
	}
	if !publicKey.Equal(&key.PublicKey) {
		return nil, newError(KindKeyMismatch, "private_key")
	}

	if err := validateExpectedIssuer(expected.IssuerCUIT, certificateIssuerCUIT(certificate)); err != nil {
		return nil, err
	}

	// Precompute runs once, before the key is published, so concurrent
	// signatures never mutate the key while they share it.
	key.Precompute()

	return &Material{
		certificate:    certificate,
		certificateDER: certificateDER,
		privateKeyDER:  privateKeyDER,
		key:            key,
	}, nil
}

// validateExpectedIssuer requires a well-formed expected CUIT and a CUIT that
// can be extracted unambiguously from the certificate. There is no path that
// skips the fiscal identity check.
func validateExpectedIssuer(expected, actual string) error {
	if len(expected) != 11 || !isDigits(expected) {
		return newError(KindInvalidIdentity, "identity")
	}
	if actual == "" {
		return newError(KindIssuerUnverifiable, "certificate")
	}
	if actual != expected {
		return newError(KindIssuerMismatch, "certificate")
	}
	return nil
}

// certificateIssuerCUIT extracts the CUIT from the subject serial number when
// the value is unambiguous: an optional "CUIT" prefix followed by exactly 11
// digits, or exactly 11 digits alone.
func certificateIssuerCUIT(certificate *x509.Certificate) string {
	serial := strings.TrimSpace(certificate.Subject.SerialNumber)
	if serial == "" {
		return ""
	}
	if len(serial) >= len("CUIT") && strings.EqualFold(serial[:len("CUIT")], "CUIT") {
		serial = strings.TrimSpace(serial[len("CUIT"):])
	}
	if len(serial) != 11 || !isDigits(serial) {
		return ""
	}
	return serial
}

func isDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}
