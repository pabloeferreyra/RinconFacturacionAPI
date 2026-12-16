package provisioning

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/management"
)

type fakeKeys struct {
	environment string
	key         []byte
	err         error
}

func (f *fakeKeys) WithKey(_ uint32, fn func([]byte) error) error {
	if f.err != nil {
		return f.err
	}
	return fn(append([]byte(nil), f.key...))
}

func (f *fakeKeys) Environment() string { return f.environment }

type fakeStore struct{}

func (fakeStore) LockOperator(context.Context, pgx.Tx, string) (string, error) {
	return "active", nil
}
func (fakeStore) LockTenant(context.Context, pgx.Tx, string) (Tenant, error) {
	return Tenant{ID: "11111111-1111-4111-8111-111111111111", CUIT: "20123456789", State: "active"}, nil
}
func (fakeStore) FindExisting(context.Context, pgx.Tx, string, string) (string, bool, error) {
	return "", false, nil
}
func (fakeStore) LockActiveMK(context.Context, pgx.Tx, string) (int64, error) { return 1, nil }
func (fakeStore) Insert(context.Context, pgx.Tx, Record) error                { return nil }

type fakeAudit struct{}

func (fakeAudit) Insert(context.Context, pgx.Tx, management.AuditEvent) error { return nil }

func testKeys() *fakeKeys {
	return &fakeKeys{environment: "production", key: bytes.Repeat([]byte{0x42}, 32)}
}

func testService() *Service {
	service := NewWith(nil, testKeys(), fakeStore{}, fakeAudit{})
	service.now = time.Now
	return service
}

func TestParseARCAEnvironment(t *testing.T) {
	tests := []struct {
		input string
		want  wsaa.ARCAEnvironment
		ok    bool
	}{
		{"homologacion", wsaa.ARCAEnvironmentSandbox, true},
		{"  HOMOLOGACIÓN ", wsaa.ARCAEnvironmentSandbox, true},
		{"sandbox", wsaa.ARCAEnvironmentSandbox, true},
		{"produccion", wsaa.ARCAEnvironmentProduction, true},
		{"producción", wsaa.ARCAEnvironmentProduction, true},
		{"production", wsaa.ARCAEnvironmentProduction, true},
		{"", "", false},
		{"staging", "", false},
	}
	for _, test := range tests {
		got, err := ParseARCAEnvironment(test.input)
		if test.ok && (err != nil || got != test.want) {
			t.Fatalf("ParseARCAEnvironment(%q) = %q, %v", test.input, got, err)
		}
		if !test.ok && !errors.Is(err, ErrInvalidARCAEnv) {
			t.Fatalf("ParseARCAEnvironment(%q) error = %v", test.input, err)
		}
	}
}

func TestProvisionRejectsInvalidRequest(t *testing.T) {
	service := testService()
	tests := []struct {
		name string
		req  Request
	}{
		{"tenant", Request{OperatorID: "44444444-4444-4444-8444-444444444444", ARCAEnvironment: "homologacion", Envelope: []byte(`{}`)}},
		{"operator", Request{TenantID: "11111111-1111-4111-8111-111111111111", ARCAEnvironment: "homologacion", Envelope: []byte(`{}`)}},
		{"environment", Request{TenantID: "11111111-1111-4111-8111-111111111111", OperatorID: "44444444-4444-4444-8444-444444444444", ARCAEnvironment: "staging", Envelope: []byte(`{}`)}},
		{"cuit", Request{TenantID: "11111111-1111-4111-8111-111111111111", OperatorID: "44444444-4444-4444-8444-444444444444", ARCAEnvironment: "homologacion", ExpectedCUIT: "123", Envelope: []byte(`{}`)}},
		{"empty envelope", Request{TenantID: "11111111-1111-4111-8111-111111111111", OperatorID: "44444444-4444-4444-8444-444444444444", ARCAEnvironment: "homologacion"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.Provision(context.Background(), test.req); err == nil {
				t.Fatal("Provision accepted an invalid request")
			}
		})
	}
}

type credentialFixture struct {
	key     *rsa.PrivateKey
	certDER []byte
	keyDER  []byte
}

var (
	fixtureOnce sync.Once
	fixtureVal  credentialFixture
	fixtureErr  error
)

func testFixture(t *testing.T) credentialFixture {
	t.Helper()
	fixtureOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fixtureErr = err
			return
		}
		now := time.Now().UTC()
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "import test", SerialNumber: "CUIT 20123456789"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			fixtureErr = err
			return
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			fixtureErr = err
			return
		}
		fixtureVal = credentialFixture{key: key, certDER: certDER, keyDER: keyDER}
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixtureVal
}

func envelopeFor(t *testing.T, fixture credentialFixture) []byte {
	t.Helper()
	return envelopeWith(t, fixture.certDER, fixture.keyDER)
}

func envelopeWith(t *testing.T, certDER, keyDER []byte) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"format":                credential.FormatName,
		"version":               credential.FormatVersion,
		"certificate_der":       base64.StdEncoding.EncodeToString(certDER),
		"private_key_pkcs8_der": base64.StdEncoding.EncodeToString(keyDER),
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestProvisionRejectsInvalidCredentials(t *testing.T) {
	fixture := testFixture(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	expiredKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expiredTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "expired", SerialNumber: "CUIT 20123456789"},
		NotBefore:             time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2025, time.February, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	expiredDER, err := x509.CreateCertificate(rand.Reader, expiredTemplate, expiredTemplate, &expiredKey.PublicKey, expiredKey)
	if err != nil {
		t.Fatal(err)
	}
	expiredKeyDER, err := x509.MarshalPKCS8PrivateKey(expiredKey)
	if err != nil {
		t.Fatal(err)
	}

	valid := envelopeFor(t, fixture)
	base := Request{
		TenantID:        "11111111-1111-4111-8111-111111111111",
		OperatorID:      "44444444-4444-4444-8444-444444444444",
		ARCAEnvironment: "homologacion",
		ExpectedCUIT:    "20123456789",
	}
	tests := []struct {
		name string
		body []byte
	}{
		{"invalid json", []byte(`{`)},
		{"invalid base64", []byte(`{"format":"arca-fiscal-credential","version":1,"certificate_der":"!!!","private_key_pkcs8_der":"!!!"}`)},
		{"invalid certificate", envelopeWith(t, []byte("not a certificate"), fixture.keyDER)},
		{"invalid private key", envelopeWith(t, fixture.certDER, []byte("not a key"))},
		{"key mismatch", envelopeWith(t, fixture.certDER, otherDER)},
		{"expired certificate", envelopeWith(t, expiredDER, expiredKeyDER)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := base
			req.Envelope = test.body
			_, err := testService().Provision(context.Background(), req)
			if err == nil {
				t.Fatal("Provision accepted an invalid credential")
			}
			if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(fixture.keyDER)) {
				t.Fatal("error contains private key material")
			}
		})
	}

	wrongCUIT := base
	wrongCUIT.ExpectedCUIT = "20999999999"
	wrongCUIT.Envelope = valid
	if _, err := testService().Provision(context.Background(), wrongCUIT); err == nil {
		t.Fatal("Provision accepted a CUIT mismatch")
	}
}

func TestEncryptRejectsRandomFailure(t *testing.T) {
	service := testService()
	service.random = failingReader{}
	_, err := service.encrypt([]byte("plaintext"), encryptInput{
		CredentialID:      "33333333-3333-4333-8333-333333333333",
		TenantID:          "11111111-1111-4111-8111-111111111111",
		ARCAEnvironment:   "sandbox",
		CryptoEnvironment: "production",
		MKVersion:         1,
	})
	if !errors.Is(err, ErrEncryption) {
		t.Fatalf("encrypt error = %v, want %v", err, ErrEncryption)
	}
}

func TestEncryptRejectsMissingMK(t *testing.T) {
	service := testService()
	service.keys = &fakeKeys{environment: "production", err: errors.New("mk missing")}
	_, err := service.encrypt([]byte("plaintext"), encryptInput{
		CredentialID:      "33333333-3333-4333-8333-333333333333",
		TenantID:          "11111111-1111-4111-8111-111111111111",
		ARCAEnvironment:   "sandbox",
		CryptoEnvironment: "production",
		MKVersion:         1,
	})
	if err == nil {
		t.Fatal("encrypt accepted a missing MK")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
