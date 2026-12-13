package cms

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
)

const testCUIT = "20123456789"

func testMaterial(t *testing.T) *credential.Material {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			CommonName:   "wsaa-test",
			Organization: []string{"Empresa Test SA"},
			Country:      []string{"AR"},
			SerialNumber: "CUIT " + testCUIT,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	material, err := credential.Import(certificatePEM, keyPEM, credential.Expected{IssuerCUIT: testCUIT}, credential.Options{})
	if err != nil {
		t.Fatalf("import material: %v", err)
	}
	t.Cleanup(material.Destroy)
	return material
}

func TestSignProducesAttachedSHA1SignedData(t *testing.T) {
	material := testMaterial(t)
	certificate := material.Certificate()
	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	tra := []byte(`<?xml version="1.0"?><loginTicketRequest version="1.0"></loginTicketRequest>`)

	der, err := Sign(tra, certificate, signer)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	parsed, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !bytes.Equal(parsed.Content, tra) {
		t.Fatal("content is detached or altered")
	}
	if len(parsed.Certificates) != 1 || !parsed.Certificates[0].Equal(certificate) {
		t.Fatal("signing certificate is not included")
	}
	if len(parsed.Signers) != 1 {
		t.Fatalf("signers = %d; want 1", len(parsed.Signers))
	}
	digestOID := "1.3.14.3.2.26"
	if parsed.Signers[0].DigestAlgorithm.Algorithm.String() != digestOID {
		t.Fatalf("digest algorithm = %s; want SHA-1", parsed.Signers[0].DigestAlgorithm.Algorithm)
	}
	signatureOID := "1.2.840.113549.1.1.5"
	if parsed.Signers[0].DigestEncryptionAlgorithm.Algorithm.String() != signatureOID {
		t.Fatalf("signature algorithm = %s; want RSA SHA-1", parsed.Signers[0].DigestEncryptionAlgorithm.Algorithm)
	}
	if err := parsed.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestSignRejectedAfterDestroy(t *testing.T) {
	material := testMaterial(t)
	certificate := material.Certificate()
	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	material.Destroy()
	if _, err := Sign([]byte("<tra/>"), certificate, signer); err == nil {
		t.Fatal("signature succeeded after Destroy")
	}
}

func TestSignRejectsMismatchedKey(t *testing.T) {
	first := testMaterial(t)
	second := testMaterial(t)
	signer, err := second.Signer()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	_, err = Sign([]byte("<tra/>"), first.Certificate(), signer)
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v; want ErrInvalidInput", err)
	}
}

func TestSignRejectsEmptyInput(t *testing.T) {
	material := testMaterial(t)
	signer, err := material.Signer()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	if _, err := Sign(nil, material.Certificate(), signer); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v; want ErrInvalidInput", err)
	}
	if _, err := Sign([]byte("<tra/>"), nil, signer); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v; want ErrInvalidInput", err)
	}
	if _, err := Sign([]byte("<tra/>"), material.Certificate(), nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v; want ErrInvalidInput", err)
	}
}
