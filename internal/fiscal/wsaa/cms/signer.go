// Package cms builds the CMS SignedData that WSAA requires.
//
// WSAA requires SHA-1 with RSA. This is the only place in the project where
// SHA-1 is used, and it exists only for interoperability with ARCA WSAA. Do not
// copy this choice into any other cryptographic primitive: the approved
// primitives for credentials use SHA-256 and AES-GCM.
package cms

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/digitorus/pkcs7"
)

// ErrInvalidInput rejects incomplete or mismatched signing input.
var ErrInvalidInput = errors.New("cms: invalid signing input")

// Sign returns the DER encoded CMS SignedData over tra.
//
// The structure is attached (the TRA stays inside the CMS), signed with
// SHA-1 + RSA PKCS#1 v1.5 and includes the end-entity certificate. Detach is
// never called. The pinned pkcs7 version derives the signature algorithm from
// the SHA-1 digest and the RSA public key.
func Sign(tra []byte, certificate *x509.Certificate, signer crypto.Signer) ([]byte, error) {
	if len(tra) == 0 || certificate == nil || signer == nil {
		return nil, ErrInvalidInput
	}
	if len(certificate.Raw) == 0 {
		return nil, ErrInvalidInput
	}
	// The certificate and the signer must belong to the same key pair. WSAA
	// verifies the signature against the included certificate, so a mismatch
	// must fail before any byte leaves this package.
	public, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: signer is not RSA", ErrInvalidInput)
	}
	certificateKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: certificate is not RSA", ErrInvalidInput)
	}
	if !public.Equal(certificateKey) {
		return nil, fmt.Errorf("%w: signer and certificate differ", ErrInvalidInput)
	}

	signed, err := pkcs7.NewSignedData(tra)
	if err != nil {
		return nil, fmt.Errorf("cms: initialize signed data: %w", err)
	}
	// SHA-1 is explicit. The pinned version never falls back to another
	// digest and never upgrades to SHA-256.
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA1)
	if err := signed.AddSigner(certificate, signer, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, fmt.Errorf("cms: add signer: %w", err)
	}
	der, err := signed.Finish()
	if err != nil {
		return nil, fmt.Errorf("cms: finish signed data: %w", err)
	}
	return der, nil
}
