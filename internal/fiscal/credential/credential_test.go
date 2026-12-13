package credential

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)

const testIssuerCUIT = "20123456789"

func testOptions() Options {
	return Options{Now: func() time.Time { return testNow }}
}

var (
	key2048Once sync.Once
	key2048Val  *rsa.PrivateKey
	key2048Err  error

	key4096Once sync.Once
	key4096Val  *rsa.PrivateKey
	key4096Err  error

	otherKeyOnce sync.Once
	otherKeyVal  *rsa.PrivateKey
	otherKeyErr  error
)

func testKey2048(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key2048Once.Do(func() { key2048Val, key2048Err = rsa.GenerateKey(rand.Reader, 2048) })
	if key2048Err != nil {
		t.Fatalf("generate RSA 2048 key: %v", key2048Err)
	}
	return key2048Val
}

func testKey4096(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key4096Once.Do(func() { key4096Val, key4096Err = rsa.GenerateKey(rand.Reader, 4096) })
	if key4096Err != nil {
		t.Fatalf("generate RSA 4096 key: %v", key4096Err)
	}
	return key4096Val
}

func testOtherKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	otherKeyOnce.Do(func() { otherKeyVal, otherKeyErr = rsa.GenerateKey(rand.Reader, 2048) })
	if otherKeyErr != nil {
		t.Fatalf("generate second RSA 2048 key: %v", otherKeyErr)
	}
	return otherKeyVal
}

func certificateDER(t *testing.T, key *rsa.PrivateKey, modify func(*x509.Certificate)) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "credential test", SerialNumber: "CUIT 20123456789"},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if modify != nil {
		modify(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func certificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func privateKeyPEM(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type testInputs struct {
	key     *rsa.PrivateKey
	certDER []byte
	certPEM []byte
	keyDER  []byte
	keyPEM  []byte
}

func newTestInputs(t *testing.T) testInputs {
	t.Helper()
	key := testKey2048(t)
	certDER := certificateDER(t, key, nil)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	return testInputs{
		key:     key,
		certDER: certDER,
		certPEM: certificatePEM(certDER),
		keyDER:  keyDER,
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func newTestInputsWithSerial(t *testing.T, serial string) testInputs {
	t.Helper()
	key := testKey2048(t)
	certDER := certificateDER(t, key, func(certificate *x509.Certificate) {
		certificate.Subject.SerialNumber = serial
	})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	return testInputs{
		key:     key,
		certDER: certDER,
		certPEM: certificatePEM(certDER),
		keyDER:  keyDER,
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func rawEnvelope(t *testing.T, certificateDER, privateKeyDER []byte) []byte {
	t.Helper()
	data, err := json.Marshal(envelope{
		Format:             FormatName,
		Version:            FormatVersion,
		CertificateDER:     base64.StdEncoding.EncodeToString(certificateDER),
		PrivateKeyPKCS8DER: base64.StdEncoding.EncodeToString(privateKeyDER),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return data
}

func importInputs(t *testing.T, in testInputs, expected Expected) *Material {
	t.Helper()
	material, err := Import(in.certPEM, in.keyPEM, expected, testOptions())
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	t.Cleanup(material.Destroy)
	return material
}

func mustEncode(t *testing.T, material *Material) []byte {
	t.Helper()
	data, err := material.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	return data
}

func decodeOK(t *testing.T, data []byte, expected Expected) *Material {
	t.Helper()
	material, err := Decode(data, expected, testOptions())
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	t.Cleanup(material.Destroy)
	return material
}

func requireKind(t *testing.T, err error, kind Kind) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected kind %s, got nil", kind)
	}
	var typed *Error
	if !errors.As(err, &typed) || typed.Kind != kind {
		t.Fatalf("error = %v, want kind %s", err, kind)
	}
}

func TestImportEncodeDecode(t *testing.T) {
	in := newTestInputs(t)
	material := importInputs(t, in, Expected{IssuerCUIT: "20123456789"})
	data := mustEncode(t, material)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if len(raw) != 4 {
		t.Fatalf("envelope fields = %d, want 4", len(raw))
	}

	decoded := decodeOK(t, data, Expected{IssuerCUIT: "20123456789"})
	certificate := decoded.Certificate()
	if certificate == nil {
		t.Fatal("decoded certificate is nil")
	}
	if !bytes.Equal(certificate.Raw, in.certDER) {
		t.Fatal("decoded certificate differs from the imported certificate")
	}
}

func TestEnvelopeUsesApprovedValues(t *testing.T) {
	in := newTestInputs(t)
	material := importInputs(t, in, Expected{IssuerCUIT: testIssuerCUIT})
	data := mustEncode(t, material)

	var value struct {
		Format      string `json:"format"`
		Version     int    `json:"version"`
		Certificate string `json:"certificate_der"`
		PrivateKey  string `json:"private_key_pkcs8_der"`
	}
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if value.Format != FormatName || value.Version != FormatVersion {
		t.Fatalf("format/version = %q/%d", value.Format, value.Version)
	}
	decodedCertificate, err := base64.StdEncoding.Strict().DecodeString(value.Certificate)
	if err != nil || !bytes.Equal(decodedCertificate, in.certDER) {
		t.Fatal("envelope certificate is not the imported DER")
	}
	if _, err := x509.ParsePKCS8PrivateKey(mustBase64(t, value.PrivateKey)); err != nil {
		t.Fatalf("envelope key is not PKCS#8: %v", err)
	}
}

func mustBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	return decoded
}

func TestImportDERInputs(t *testing.T) {
	in := newTestInputs(t)
	material, err := Import(in.certDER, in.keyDER, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	if err != nil {
		t.Fatalf("Import() DER error = %v", err)
	}
	defer material.Destroy()
	if material.Certificate() == nil {
		t.Fatal("certificate is nil")
	}
}

func TestPKCS1NormalizedToPKCS8(t *testing.T) {
	in := newTestInputs(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(in.key),
	})
	material, err := Import(in.certPEM, keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	if err != nil {
		t.Fatalf("Import() PKCS#1 error = %v", err)
	}
	defer material.Destroy()

	data := mustEncode(t, material)
	var value envelope
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(mustBase64(t, value.PrivateKeyPKCS8DER)); err != nil {
		t.Fatalf("stored key is not PKCS#8: %v", err)
	}
}

func TestRSA4096(t *testing.T) {
	key := testKey4096(t)
	certDER := certificateDER(t, key, nil)
	certPEM := certificatePEM(certDER)
	keyPEM := privateKeyPEM(t, key)

	material, err := Import(certPEM, keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	if err != nil {
		t.Fatalf("Import() RSA 4096 error = %v", err)
	}
	defer material.Destroy()
	if material.Certificate() == nil {
		t.Fatal("certificate is nil")
	}
}

func TestKeyMismatch(t *testing.T) {
	in := newTestInputs(t)
	other := testOtherKey(t)
	_, err := Import(in.certPEM, privateKeyPEM(t, other), Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindKeyMismatch)
}

func TestECPrivateKeyRejected(t *testing.T) {
	in := newTestInputs(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
	_, err = Import(in.certPEM, ecPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindUnsupportedKeyType)
}

func TestWeakRSARejected(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate weak key: %v", err)
	}
	weakCert := certificatePEM(certificateDER(t, weakKey, nil))
	_, err = Import(weakCert, privateKeyPEM(t, weakKey), Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindWeakKey)
}

func TestCertificateExpired(t *testing.T) {
	in := newTestInputs(t)
	expired := certificatePEM(certificateDER(t, in.key, func(certificate *x509.Certificate) {
		certificate.NotBefore = testNow.Add(-48 * time.Hour)
		certificate.NotAfter = testNow.Add(-24 * time.Hour)
	}))
	_, err := Import(expired, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindCertificateExpired)
}

func TestCertificateNotYetValid(t *testing.T) {
	in := newTestInputs(t)
	future := certificatePEM(certificateDER(t, in.key, func(certificate *x509.Certificate) {
		certificate.NotBefore = testNow.Add(24 * time.Hour)
		certificate.NotAfter = testNow.Add(48 * time.Hour)
	}))
	_, err := Import(future, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindCertificateNotYetValid)
}

func TestCertificateNotYetValidWithClockSkew(t *testing.T) {
	in := newTestInputs(t)
	future := certificatePEM(certificateDER(t, in.key, func(certificate *x509.Certificate) {
		certificate.NotBefore = testNow.Add(2 * time.Minute)
		certificate.NotAfter = testNow.Add(24 * time.Hour)
	}))
	material, err := Import(future, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, Options{
		Now:       func() time.Time { return testNow },
		ClockSkew: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Import() with clock skew error = %v", err)
	}
	material.Destroy()
}

func TestCACertificateRejected(t *testing.T) {
	in := newTestInputs(t)
	ca := certificatePEM(certificateDER(t, in.key, func(certificate *x509.Certificate) {
		certificate.IsCA = true
		certificate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	}))
	_, err := Import(ca, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindCertificateIsCA)
}

func TestCertificateWithoutDigitalSignatureRejected(t *testing.T) {
	in := newTestInputs(t)
	noSigning := certificatePEM(certificateDER(t, in.key, func(certificate *x509.Certificate) {
		certificate.KeyUsage = x509.KeyUsageCertSign
	}))
	_, err := Import(noSigning, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindCertificateNotForSigning)
}

func TestIssuerCUITValidation(t *testing.T) {
	tests := []struct {
		name     string
		serial   string
		expected string
		want     Kind
		wantOK   bool
	}{
		{"correct prefixed", "CUIT 20123456789", testIssuerCUIT, "", true},
		{"correct bare digits", "20123456789", testIssuerCUIT, "", true},
		{"correct case-insensitive prefix", "cuit 20123456789", testIssuerCUIT, "", true},
		{"correct surrounding spaces", "  CUIT   20123456789  ", testIssuerCUIT, "", true},
		{"empty serial", "", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"serial without cuit", "no-cuit", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"multiple numbers", "CUIT 20123456789 20999999999", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"cuit with extra text", "CUIT 20123456789 (sucursal)", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"cuit with separators", "CUIT 20-12345678-9", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"cuit as substring only", "X20123456789", testIssuerCUIT, KindIssuerUnverifiable, false},
		{"different cuit", "CUIT 20999999999", testIssuerCUIT, KindIssuerMismatch, false},
		{"empty expected", "CUIT 20123456789", "", KindInvalidIdentity, false},
		{"invalid expected letters", "CUIT 20123456789", "not-a-cuit", KindInvalidIdentity, false},
		{"invalid expected short", "CUIT 20123456789", "2012345678", KindInvalidIdentity, false},
		{"invalid expected long", "CUIT 20123456789", "201234567890", KindInvalidIdentity, false},
		{"invalid expected spaces", "CUIT 20123456789", " 20123456789", KindInvalidIdentity, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := newTestInputsWithSerial(t, test.serial)
			expected := Expected{IssuerCUIT: test.expected}

			material, err := Import(in.certPEM, in.keyPEM, expected, testOptions())
			if test.wantOK {
				if err != nil {
					t.Fatalf("Import() error = %v", err)
				}
				material.Destroy()
			} else if err == nil {
				material.Destroy()
				t.Fatalf("Import() accepted the credential, want kind %s", test.want)
			} else {
				requireKind(t, err, test.want)
			}

			decoded, err := Decode(rawEnvelope(t, in.certDER, in.keyDER), expected, testOptions())
			if test.wantOK {
				if err != nil {
					t.Fatalf("Decode() error = %v", err)
				}
				decoded.Destroy()
			} else if err == nil {
				decoded.Destroy()
				t.Fatalf("Decode() accepted the credential, want kind %s", test.want)
			} else {
				requireKind(t, err, test.want)
			}
		})
	}
}

func TestDecodeRejectsMalformedEnvelopes(t *testing.T) {
	in := newTestInputs(t)
	material := importInputs(t, in, Expected{IssuerCUIT: testIssuerCUIT})
	valid := mustEncode(t, material)
	certB64 := base64.StdEncoding.EncodeToString(in.certDER)
	keyB64 := base64.StdEncoding.EncodeToString(in.keyDER)

	mutate := func(name string, value any) []byte {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(valid, &raw); err != nil {
			t.Fatalf("unmarshal envelope: %v", err)
		}
		if value == nil {
			delete(raw, name)
		} else {
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatalf("marshal value: %v", err)
			}
			raw[name] = encoded
		}
		out, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("marshal envelope: %v", err)
		}
		return out
	}

	duplicate := []byte(`{"format":"` + FormatName + `","version":1,"version":1,` +
		`"certificate_der":"` + certB64 + `","private_key_pkcs8_der":"` + keyB64 + `"}`)
	trailing := append(append([]byte(nil), valid...), []byte(`{}`)...)
	oversizedField := mutate("certificate_der", base64.StdEncoding.EncodeToString(make([]byte, MaxCertificateDERSize+1)))

	tests := []struct {
		name string
		data []byte
		kind Kind
	}{
		{"invalid json", []byte("{"), KindMalformedJSON},
		{"top level array", []byte("[]"), KindMalformedJSON},
		{"top level null", []byte("null"), KindMalformedJSON},
		{"duplicate field", duplicate, KindDuplicateField},
		{"trailing data", trailing, KindMalformedJSON},
		{"unknown field", mutate("extra", "x"), KindUnknownField},
		{"missing field", mutate("format", nil), KindMissingField},
		{"unknown version", mutate("version", 2), KindUnsupportedVersion},
		{"version type", mutate("version", "1"), KindMalformedJSON},
		{"invalid format", mutate("format", "other"), KindInvalidFormat},
		{"invalid base64", mutate("certificate_der", "!!!"), KindMalformedBase64},
		{"base64 with newline", mutate("certificate_der", certB64+"\n"), KindMalformedBase64},
		{"oversized field", oversizedField, KindOversized},
		{"oversized envelope", make([]byte, MaxEnvelopeSize+1), KindOversized},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Decode(test.data, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
			requireKind(t, err, test.kind)
		})
	}
}

func TestDecodeRejectsMismatchedKey(t *testing.T) {
	in := newTestInputs(t)
	other := testOtherKey(t)
	data, err := json.Marshal(envelope{
		Format:             FormatName,
		Version:            FormatVersion,
		CertificateDER:     base64.StdEncoding.EncodeToString(in.certDER),
		PrivateKeyPKCS8DER: base64.StdEncoding.EncodeToString(pemKeyDER(t, other)),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	_, err = Decode(data, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindKeyMismatch)
}

func pemKeyDER(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	return der
}

func TestImportRejectsMalformedPEM(t *testing.T) {
	in := newTestInputs(t)

	multiple := append(append([]byte(nil), in.certPEM...), in.certPEM...)
	_, err := Import(multiple, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindMultipleCertificates)

	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("secret")})
	_, err = Import(in.certPEM, encrypted, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindEncryptedPrivateKey)

	leading := append([]byte("garbage\n"), in.certPEM...)
	_, err = Import(leading, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindMalformedPEM)

	_, err = Import([]byte("junk"), in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindMalformedCertificate)

	_, err = Import(in.certPEM, []byte("junk"), Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	requireKind(t, err, KindMalformedPrivateKey)
}

func TestSignerProducesVerifiableSignature(t *testing.T) {
	in := newTestInputs(t)
	material := importInputs(t, in, Expected{IssuerCUIT: testIssuerCUIT})

	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("Signer() error = %v", err)
	}
	digest := sha256.Sum256([]byte("wsaa traffic"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	publicKey := material.Certificate().PublicKey.(*rsa.PublicKey)
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestDestroy(t *testing.T) {
	in := newTestInputs(t)
	material, err := Import(in.certPEM, in.keyPEM, Expected{IssuerCUIT: testIssuerCUIT}, testOptions())
	if err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("Signer() error = %v", err)
	}
	if _, err := material.Encode(); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	material.Destroy()
	material.Destroy()

	if material.Certificate() != nil {
		t.Fatal("Certificate() is not nil after Destroy")
	}
	if _, err := material.Encode(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Encode() after Destroy error = %v", err)
	}
	if _, err := material.Signer(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Signer() after Destroy error = %v", err)
	}
	digest := sha256.Sum256([]byte("data"))
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sign() after Destroy error = %v", err)
	}
	for _, b := range material.certificateDER {
		if b != 0 {
			t.Fatal("certificate DER was not cleared")
		}
	}
	for _, b := range material.privateKeyDER {
		if b != 0 {
			t.Fatal("private key DER was not cleared")
		}
	}
}

func TestConcurrentSignAndDestroy(t *testing.T) {
	in := newTestInputs(t)
	material := importInputs(t, in, Expected{IssuerCUIT: testIssuerCUIT})
	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("Signer() error = %v", err)
	}
	digest := sha256.Sum256([]byte("concurrent"))

	const goroutines = 8
	const signatures = 25
	var wait sync.WaitGroup
	failures := make(chan error, goroutines*signatures)
	for i := 0; i < goroutines; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for j := 0; j < signatures; j++ {
				if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil && !errors.Is(err, ErrClosed) {
					failures <- err
					return
				}
			}
		}()
	}
	time.Sleep(10 * time.Millisecond)
	material.Destroy()
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("unexpected sign error: %v", err)
	}
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sign() after concurrent Destroy error = %v", err)
	}
}
