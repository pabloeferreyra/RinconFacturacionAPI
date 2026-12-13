package wsaa

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"time"
)

const (
	// serviceWSFE is the only WSAA service supported by this package.
	serviceWSFE = "wsfe"

	traValidity = 10 * time.Minute
	traVersion  = "1.0"

	traSandboxEndpoint    = "https://wsaahomo.afip.gov.ar/ws/services/LoginCms"
	traProductionEndpoint = "https://wsaa.afip.gov.ar/ws/services/LoginCms"

	traSandboxDestination    = "cn=wsaahomo,o=afip,c=ar,serialNumber=CUIT 33693450239"
	traProductionDestination = "cn=wsaa,o=afip,c=ar,serialNumber=CUIT 33693450239"
)

type traHeader struct {
	Source         string `xml:"source,omitempty"`
	Destination    string `xml:"destination,omitempty"`
	UniqueID       uint32 `xml:"uniqueId"`
	GenerationTime string `xml:"generationTime"`
	ExpirationTime string `xml:"expirationTime"`
}

type traDocument struct {
	XMLName xml.Name  `xml:"loginTicketRequest"`
	Version string    `xml:"version,attr"`
	Header  traHeader `xml:"header"`
	Service string    `xml:"service"`
}

// endpointFor returns the fixed WSAA endpoint of one ARCA environment.
func endpointFor(environment ARCAEnvironment) (string, error) {
	switch environment {
	case ARCAEnvironmentSandbox:
		return traSandboxEndpoint, nil
	case ARCAEnvironmentProduction:
		return traProductionEndpoint, nil
	default:
		return "", ErrInvalidRequest
	}
}

// destinationFor returns the WSAA distinguished name of one ARCA environment.
func destinationFor(environment ARCAEnvironment) (string, error) {
	switch environment {
	case ARCAEnvironmentSandbox:
		return traSandboxDestination, nil
	case ARCAEnvironmentProduction:
		return traProductionDestination, nil
	default:
		return "", ErrInvalidRequest
	}
}

// BuildTRA builds the LoginTicketRequest XML. The source field is omitted on
// purpose: WSAA then uses the signing certificate from the CMS.
func BuildTRA(environment ARCAEnvironment, uniqueID uint32, now time.Time) ([]byte, error) {
	destination, err := destinationFor(environment)
	if err != nil {
		return nil, err
	}
	if uniqueID == 0 {
		return nil, fmt.Errorf("%w: zero uniqueId", ErrInvalidRequest)
	}
	if now.IsZero() {
		return nil, fmt.Errorf("%w: zero time", ErrInvalidRequest)
	}
	generation := now.UTC().Format(time.RFC3339)
	expiration := now.UTC().Add(traValidity).Format(time.RFC3339)
	document := traDocument{
		Version: traVersion,
		Header: traHeader{
			Destination:    destination,
			UniqueID:       uniqueID,
			GenerationTime: generation,
			ExpirationTime: expiration,
		},
		Service: serviceWSFE,
	}
	payload, err := xml.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("%w: build TRA", ErrInvalidRequest)
	}
	return append([]byte(xml.Header), payload...), nil
}

// newUniqueID returns a non-zero 32 bit random identifier.
func newUniqueID() (uint32, error) {
	var buffer [4]byte
	for attempt := 0; attempt < 4; attempt++ {
		if _, err := rand.Read(buffer[:]); err != nil {
			return 0, fmt.Errorf("%w: generate uniqueId", ErrInvalidRequest)
		}
		value := binary.BigEndian.Uint32(buffer[:])
		if value != 0 {
			return value, nil
		}
	}
	return 0, fmt.Errorf("%w: generate uniqueId", ErrInvalidRequest)
}
