package wsaa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
)

const (
	testTenantID     = "11111111-1111-4111-8111-111111111111"
	testCredentialID = "22222222-2222-4222-8222-222222222222"
	testCUIT         = "20123456789"
	testCryptoEnv    = "homologacion"
)

type testMaterial struct {
	material    *credential.Material
	certificate *x509.Certificate
}

func newTestMaterial(t *testing.T, commonName, cuit string) *testMaterial {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Empresa Test SA"},
			Country:      []string{"AR"},
			SerialNumber: "CUIT " + cuit,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	material, err := credential.Import(certificatePEM, keyPEM, credential.Expected{IssuerCUIT: cuit}, credential.Options{})
	if err != nil {
		t.Fatalf("import material: %v", err)
	}
	t.Cleanup(material.Destroy)
	return &testMaterial{material: material, certificate: certificate}
}

func defaultMaterial(t *testing.T) *testMaterial {
	t.Helper()
	return newTestMaterial(t, "srv-test", testCUIT)
}

func ticketDestination(certificate *x509.Certificate) string {
	return fmt.Sprintf("CN=%s, O=%s, C=%s, SERIALNUMBER=%s",
		certificate.Subject.CommonName,
		certificate.Subject.Organization[0],
		certificate.Subject.Country[0],
		certificate.Subject.SerialNumber)
}

func ticketXML(source, destination string, uniqueID uint32, generation, expiration time.Time, token, sign string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<loginTicketResponse version="1.0">
  <header>
    <source>%s</source>
    <destination>%s</destination>
    <uniqueId>%d</uniqueId>
    <generationTime>%s</generationTime>
    <expirationTime>%s</expirationTime>
  </header>
  <credentials>
    <token>%s</token>
    <sign>%s</sign>
  </credentials>
</loginTicketResponse>`,
		source, destination, uniqueID,
		generation.UTC().Format(time.RFC3339),
		expiration.UTC().Format(time.RFC3339),
		token, sign)
}

func ticketExpectationFor(t *testing.T, certificate *x509.Certificate, requestedAt time.Time, uniqueID uint32) ticketExpectation {
	t.Helper()
	return ticketExpectation{
		UniqueID:        uniqueID,
		ARCAEnvironment: ARCAEnvironmentSandbox,
		Certificate:     certificate,
		RequestedAt:     requestedAt,
		Now:             requestedAt.Add(30 * time.Second),
		ClockSkew:       5 * time.Minute,
	}
}

func TestParseTicketValid(t *testing.T) {
	material := defaultMaterial(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	data := ticketXML(traSandboxDestination, ticketDestination(material.certificate), 99,
		now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")

	ticket, err := ParseTicket([]byte(data), ticketExpectationFor(t, material.certificate, now, 99))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if string(ticket.Token) != "token-value" || string(ticket.Sign) != "sign-value" {
		t.Fatalf("token/sign = %q/%q", ticket.Token, ticket.Sign)
	}
	if ticket.UniqueID != 99 {
		t.Fatalf("uniqueId = %d", ticket.UniqueID)
	}
	if !ticket.Reusable(now, 0) {
		t.Fatal("ticket not reusable")
	}
}

func TestParseTicketAcceptsAttributeOrderAndCase(t *testing.T) {
	material := defaultMaterial(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	destination := fmt.Sprintf("serialNumber=%s, c=%s, o=%s, cn=%s",
		strings.ToUpper(strings.ReplaceAll(material.certificate.Subject.SerialNumber, "CUIT ", "cuit ")),
		strings.ToLower(material.certificate.Subject.Country[0]),
		strings.ToLower(material.certificate.Subject.Organization[0]),
		strings.ToLower(material.certificate.Subject.CommonName))
	data := ticketXML(strings.ToUpper(traSandboxDestination), destination, 99,
		now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")

	if _, err := ParseTicket([]byte(data), ticketExpectationFor(t, material.certificate, now, 99)); err != nil {
		t.Fatalf("parse: %v", err)
	}
}

func TestParseTicketRejectsStructuralProblems(t *testing.T) {
	material := defaultMaterial(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	destination := ticketDestination(material.certificate)
	valid := ticketXML(traSandboxDestination, destination, 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")
	expected := ticketExpectationFor(t, material.certificate, now, 99)

	cases := map[string]string{
		"empty":              "",
		"malformed":          "<loginTicketResponse>",
		"missing generation": strings.Replace(valid, "<generationTime>"+now.Add(-time.Minute).UTC().Format(time.RFC3339)+"</generationTime>", "", 1),
		"missing token":      strings.Replace(valid, "<token>token-value</token>", "", 1),
		"empty token":        strings.Replace(valid, "<token>token-value</token>", "<token> </token>", 1),
		"duplicate header":   strings.Replace(valid, "<header>", "<header><header>", 1),
		"duplicate source":   strings.Replace(valid, "<source>", "<source>x</source><source>", 1),
		"unknown element":    strings.Replace(valid, "<credentials>", "<extra/><credentials>", 1),
		"wrong version":      strings.Replace(valid, `version="1.0"`, `version="2.0"`, 1),
		"credentials first":  strings.Replace(strings.Replace(valid, "<credentials>", "<header-placeholder/>", 1), "<header>", "<header>", 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTicket([]byte(data), expected)
			if !errors.Is(err, ErrTicketInvalid) {
				t.Fatalf("error = %v; want ErrTicketInvalid", err)
			}
		})
	}
}

func TestParseTicketRejectsWrongIdentity(t *testing.T) {
	material := defaultMaterial(t)
	other := newTestMaterial(t, "other-server", testCUIT)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	expected := ticketExpectationFor(t, material.certificate, now, 99)

	valid := ticketXML(traSandboxDestination, ticketDestination(material.certificate), 99,
		now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign")

	cases := map[string]string{
		"uniqueId":    ticketXML(traSandboxDestination, ticketDestination(material.certificate), 100, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"),
		"source":      ticketXML(traProductionDestination, ticketDestination(material.certificate), 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"),
		"destination": ticketXML(traSandboxDestination, ticketDestination(other.certificate), 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"),
		"unknown DN":  ticketXML(traSandboxDestination, ticketDestination(material.certificate)+", OU=other", 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"),
		"escaped DN":  ticketXML(traSandboxDestination, strings.Replace(ticketDestination(material.certificate), "Empresa Test SA", `Empresa\, Test SA`, 1), 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"),
	}
	if _, err := ParseTicket([]byte(valid), expected); err != nil {
		t.Fatalf("valid ticket: %v", err)
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseTicket([]byte(data), expected); !errors.Is(err, ErrTicketInvalid) {
				t.Fatalf("error = %v; want ErrTicketInvalid", err)
			}
		})
	}
}

func TestParseTicketRejectsInvalidDates(t *testing.T) {
	material := defaultMaterial(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	expected := ticketExpectationFor(t, material.certificate, now, 99)
	destination := ticketDestination(material.certificate)

	cases := map[string]string{
		"expired":               ticketXML(traSandboxDestination, destination, 99, now.Add(-2*time.Hour), now.Add(-time.Minute), "token", "sign"),
		"too long":              ticketXML(traSandboxDestination, destination, 99, now.Add(-time.Minute), now.Add(-time.Minute).Add(maxTicketValidity+time.Minute), "token", "sign"),
		"future generation":     ticketXML(traSandboxDestination, destination, 99, now.Add(time.Hour), now.Add(2*time.Hour), "token", "sign"),
		"expiration before gen": ticketXML(traSandboxDestination, destination, 99, now.Add(9*time.Hour), now.Add(8*time.Hour), "token", "sign"),
		"invalid date":          strings.Replace(ticketXML(traSandboxDestination, destination, 99, now.Add(-time.Minute), now.Add(9*time.Hour), "token", "sign"), now.Add(-time.Minute).UTC().Format(time.RFC3339), "not-a-date", 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTicket([]byte(data), expected)
			if !errors.Is(err, ErrTicketInvalid) && !errors.Is(err, ErrTicketExpired) {
				t.Fatalf("error = %v; want invalid or expired", err)
			}
		})
	}
}

func TestParseTicketRejectsOversizedFields(t *testing.T) {
	material := defaultMaterial(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	expected := ticketExpectationFor(t, material.certificate, now, 99)
	data := ticketXML(traSandboxDestination, ticketDestination(material.certificate), 99,
		now.Add(-time.Minute), now.Add(9*time.Hour), strings.Repeat("a", maxTokenLength+1), "sign")
	if _, err := ParseTicket([]byte(data), expected); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("error = %v; want ErrTicketInvalid", err)
	}
	if _, err := ParseTicket([]byte(strings.Repeat("a", maxTicketSize+1)), expected); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("oversized document error = %v", err)
	}
}

func TestTicketClearZeroesBuffers(t *testing.T) {
	ticket := Ticket{Token: []byte("token"), Sign: []byte("sign")}
	token, sign := ticket.Token, ticket.Sign
	ticket.Clear()
	for _, value := range [][]byte{token, sign} {
		for _, b := range value {
			if b != 0 {
				t.Fatal("sensitive buffer not zeroed")
			}
		}
	}
	if ticket.Token != nil || ticket.Sign != nil {
		t.Fatal("buffers not released")
	}
}
