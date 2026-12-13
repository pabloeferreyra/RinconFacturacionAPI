package credential

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"sync"
)

// Material holds one validated certificate and its private key in memory.
//
// Destroy is best effort. Go may keep copies of the data outside this struct
// (for example, temporaries from parsing or the caller's own input buffer), and
// the runtime does not guarantee that heap memory is erased. The package zeroes
// every buffer it owns and the private key components it can reach, but it does
// not promise secure erasure.
type Material struct {
	mu sync.RWMutex

	closed         bool
	certificate    *x509.Certificate
	certificateDER []byte
	privateKeyDER  []byte
	key            *rsa.PrivateKey
}

// Certificate returns a copy of the validated certificate. It returns nil after
// Destroy.
func (m *Material) Certificate() *x509.Certificate {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || m.certificate == nil {
		return nil
	}
	certificate := *m.certificate
	certificate.Raw = append([]byte(nil), m.certificate.Raw...)
	return &certificate
}

// Encode returns the plaintext JSON envelope. The caller is responsible for
// encrypting it with the approved AEAD and for clearing the returned bytes.
func (m *Material) Encode() ([]byte, error) {
	if m == nil {
		return nil, newError(KindClosed, "material")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil, newError(KindClosed, "material")
	}
	envelope := envelope{
		Format:             FormatName,
		Version:            FormatVersion,
		CertificateDER:     base64.StdEncoding.EncodeToString(m.certificateDER),
		PrivateKeyPKCS8DER: base64.StdEncoding.EncodeToString(m.privateKeyDER),
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, newError(KindMalformedJSON, "envelope")
	}
	return data, nil
}

// Signer returns a signer bound to this material. Every call checks that the
// material is still open, so a signer obtained before Destroy cannot sign after
// it. Destroy waits for signatures already in progress.
func (m *Material) Signer() (crypto.Signer, error) {
	if m == nil {
		return nil, newError(KindClosed, "material")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed || m.key == nil {
		return nil, newError(KindClosed, "material")
	}
	public := &rsa.PublicKey{N: new(big.Int).Set(m.key.N), E: m.key.E}
	return &signer{material: m, public: public}, nil
}

// Destroy clears the key and the DER buffers. It is safe to call more than once
// and safe to call while signatures are in progress.
func (m *Material) Destroy() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	zeroBytes(m.certificateDER)
	zeroBytes(m.privateKeyDER)
	if m.certificate != nil {
		zeroBytes(m.certificate.Raw)
		m.certificate = nil
	}
	if m.key != nil {
		zeroRSAKey(m.key)
		m.key = nil
	}
}

type signer struct {
	material *Material
	public   *rsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.public }

func (s *signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	material := s.material
	material.mu.RLock()
	defer material.mu.RUnlock()
	if material.closed || material.key == nil {
		return nil, newError(KindClosed, "material")
	}
	return material.key.Sign(rand, digest, opts)
}

func zeroBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

func zeroRSAKey(key *rsa.PrivateKey) {
	if key == nil {
		return
	}
	zeroBigInt(key.D)
	for _, prime := range key.Primes {
		zeroBigInt(prime)
	}
	zeroBigInt(key.Precomputed.Dp)
	zeroBigInt(key.Precomputed.Dq)
	zeroBigInt(key.Precomputed.Qinv)
	for i := range key.Precomputed.CRTValues {
		zeroBigInt(key.Precomputed.CRTValues[i].Exp)
		zeroBigInt(key.Precomputed.CRTValues[i].Coeff)
		zeroBigInt(key.Precomputed.CRTValues[i].R)
	}
	zeroBigInt(key.PublicKey.N)
}

func zeroBigInt(value *big.Int) {
	if value == nil {
		return
	}
	words := value.Bits()
	for i := range words {
		words[i] = 0
	}
	value.SetInt64(0)
}
