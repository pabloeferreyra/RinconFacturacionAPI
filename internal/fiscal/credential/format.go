// Package credential implements the versioned representation of one fiscal
// credential: an X.509 certificate and its RSA private key.
//
// The representation is a JSON envelope. The certificate is stored as X.509 DER
// and the private key as PKCS#8 DER; both use standard Base64. The envelope is
// plaintext: the caller encrypts it with the approved AEAD primitives. This
// package does not access PostgreSQL, the MK/DEK custody, AES-GCM, WSAA, or
// WSFEv1.
//
// Memory: Go cannot guarantee secure erasure. Destroy zeroes every buffer and
// big integer that this package owns, but temporaries created while parsing,
// the caller's input buffers, and copies made by the runtime may remain.
// Destroy reduces the exposure window; it is not proof that the key is gone.
package credential

import "time"

const (
	// FormatName identifies the approved envelope format.
	FormatName = "arca-fiscal-credential"
	// FormatVersion is the only supported content version.
	FormatVersion = 1

	// MaxEnvelopeSize is the maximum size of the plaintext JSON envelope.
	MaxEnvelopeSize = 64 << 10
	// MaxCertificateDERSize is the maximum size of the certificate DER.
	MaxCertificateDERSize = 16 << 10
	// MaxPrivateKeyDERSize is the maximum size of the PKCS#8 DER private key.
	MaxPrivateKeyDERSize = 16 << 10

	// MinRSABits is the smallest accepted RSA modulus.
	MinRSABits = 2048
	// MaxRSABits is the largest accepted RSA modulus.
	MaxRSABits = 4096
)

// Expected carries the identity that the credential must belong to. IssuerCUIT
// is required: Import and Decode reject an empty or malformed value.
type Expected struct {
	IssuerCUIT string
}

// Options controls the temporal validations. Now defaults to time.Now. A
// positive ClockSkew tolerates a certificate that is not yet valid.
type Options struct {
	Now       func() time.Time
	ClockSkew time.Duration
}

type envelope struct {
	Format             string `json:"format"`
	Version            int    `json:"version"`
	CertificateDER     string `json:"certificate_der"`
	PrivateKeyPKCS8DER string `json:"private_key_pkcs8_der"`
}

func (o Options) now() time.Time {
	if o.Now == nil {
		return time.Now()
	}
	return o.Now()
}

func (o Options) clockSkew() time.Duration {
	if o.ClockSkew < 0 {
		return 0
	}
	return o.ClockSkew
}
