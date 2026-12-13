package wsaa

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

type parsedTRA struct {
	XMLName xml.Name `xml:"loginTicketRequest"`
	Version string   `xml:"version,attr"`
	Header  struct {
		Source         string `xml:"source"`
		Destination    string `xml:"destination"`
		UniqueID       uint32 `xml:"uniqueId"`
		GenerationTime string `xml:"generationTime"`
		ExpirationTime string `xml:"expirationTime"`
	} `xml:"header"`
	Service string `xml:"service"`
}

func parseTRA(t *testing.T, data []byte) parsedTRA {
	t.Helper()
	var document parsedTRA
	if err := xml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse TRA: %v", err)
	}
	return document
}

func TestBuildTRASandbox(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.FixedZone("-03", -3*60*60))
	data, err := BuildTRA(ARCAEnvironmentSandbox, 42, now)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !strings.HasPrefix(string(data), xml.Header) {
		t.Fatal("missing XML declaration")
	}
	document := parseTRA(t, data)
	if document.Version != "1.0" || document.Service != "wsfe" {
		t.Fatalf("version/service = %q/%q", document.Version, document.Service)
	}
	if document.Header.Source != "" {
		t.Fatalf("source = %q; want omitted", document.Header.Source)
	}
	if document.Header.Destination != traSandboxDestination {
		t.Fatalf("destination = %q", document.Header.Destination)
	}
	if document.Header.UniqueID != 42 {
		t.Fatalf("uniqueId = %d", document.Header.UniqueID)
	}
	if document.Header.GenerationTime != "2026-12-13T15:00:00Z" {
		t.Fatalf("generationTime = %q", document.Header.GenerationTime)
	}
	if document.Header.ExpirationTime != "2026-12-13T15:10:00Z" {
		t.Fatalf("expirationTime = %q", document.Header.ExpirationTime)
	}
	if strings.Contains(string(data), "<source>") {
		t.Fatal("source element must be omitted")
	}
}

func TestBuildTRAProduction(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	data, err := BuildTRA(ARCAEnvironmentProduction, 7, now)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	document := parseTRA(t, data)
	if document.Header.Destination != traProductionDestination {
		t.Fatalf("destination = %q", document.Header.Destination)
	}
	if document.Header.GenerationTime != "2026-12-13T12:00:00Z" {
		t.Fatalf("generationTime = %q", document.Header.GenerationTime)
	}
	generation, _ := time.Parse(time.RFC3339, document.Header.GenerationTime)
	expiration, _ := time.Parse(time.RFC3339, document.Header.ExpirationTime)
	if expiration.Sub(generation) != traValidity {
		t.Fatalf("validity = %s; want %s", expiration.Sub(generation), traValidity)
	}
}

func TestBuildTRARejectsInvalidInput(t *testing.T) {
	now := time.Now()
	if _, err := BuildTRA(ARCAEnvironment("homologacion"), 1, now); err == nil {
		t.Fatal("invalid environment accepted")
	}
	if _, err := BuildTRA(ARCAEnvironmentSandbox, 0, now); err == nil {
		t.Fatal("zero uniqueId accepted")
	}
	if _, err := BuildTRA(ARCAEnvironmentSandbox, 1, time.Time{}); err == nil {
		t.Fatal("zero time accepted")
	}
}

func TestNewUniqueIDIsNonZero(t *testing.T) {
	seen := make(map[uint32]bool)
	for index := 0; index < 64; index++ {
		value, err := newUniqueID()
		if err != nil {
			t.Fatalf("uniqueId: %v", err)
		}
		if value == 0 {
			t.Fatal("zero uniqueId generated")
		}
		seen[value] = true
	}
	if len(seen) < 60 {
		t.Fatalf("uniqueId repeats: %d unique values of 64", len(seen))
	}
}
