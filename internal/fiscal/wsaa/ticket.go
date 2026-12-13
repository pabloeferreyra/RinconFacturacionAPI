package wsaa

import (
	"bytes"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	maxTicketValidity = 12 * time.Hour
	maxTokenLength    = 16 << 10
	maxSignLength     = 16 << 10
	maxTicketSize     = 64 << 10
	maxTRAHistory     = 24 * time.Hour
	ticketVersion     = "1.0"
)

// Ticket is the WSAA access ticket. Token and Sign are sensitive: they are
// kept as byte slices, never logged and never persisted.
type Ticket struct {
	Token          []byte
	Sign           []byte
	GenerationTime time.Time
	ExpirationTime time.Time
	UniqueID       uint32
}

// Reusable reports whether the ticket can be delivered for a request that
// happens at now, keeping a safety margin before expiration.
func (t Ticket) Reusable(now time.Time, margin time.Duration) bool {
	if len(t.Token) == 0 || len(t.Sign) == 0 {
		return false
	}
	if margin < 0 {
		margin = 0
	}
	return now.Before(t.ExpirationTime.Add(-margin))
}

// Clear overwrites the sensitive buffers.
func (t *Ticket) Clear() {
	if t == nil {
		return
	}
	clearBytes(t.Token)
	clearBytes(t.Sign)
	t.Token = nil
	t.Sign = nil
}

func (t Ticket) clone() Ticket {
	return Ticket{
		Token:          append([]byte(nil), t.Token...),
		Sign:           append([]byte(nil), t.Sign...),
		GenerationTime: t.GenerationTime,
		ExpirationTime: t.ExpirationTime,
		UniqueID:       t.UniqueID,
	}
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

type ticketExpectation struct {
	UniqueID        uint32
	ARCAEnvironment ARCAEnvironment
	Certificate     *x509.Certificate
	RequestedAt     time.Time
	Now             time.Time
	ClockSkew       time.Duration
}

type ticketHeader struct {
	Source      string
	Destination string
}

// ParseTicket parses and validates the LoginTicketResponse XML. The service and
// the environment are not present in the response, so they only come from the
// local request.
func ParseTicket(data []byte, expected ticketExpectation) (Ticket, error) {
	if len(data) == 0 || len(data) > maxTicketSize {
		return Ticket{}, ErrTicketInvalid
	}
	if expected.Certificate == nil || expected.UniqueID == 0 {
		return Ticket{}, ErrTicketInvalid
	}
	now := expected.Now
	if now.IsZero() {
		now = time.Now()
	}
	requestedAt := expected.RequestedAt
	if requestedAt.IsZero() {
		requestedAt = now
	}
	skew := expected.ClockSkew
	if skew < 0 {
		skew = 0
	}

	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true
	root, err := nextTicketStart(decoder)
	if err != nil || root.Name.Local != "loginTicketResponse" {
		return Ticket{}, ErrTicketInvalid
	}
	for _, attribute := range root.Attr {
		if attribute.Name.Local == "version" && attribute.Value != ticketVersion {
			return Ticket{}, ErrTicketInvalid
		}
	}

	var ticket Ticket
	var header ticketHeader
	headerSeen, credentialsSeen := false, false
	for {
		token, err := decoder.Token()
		if err != nil {
			return Ticket{}, ErrTicketInvalid
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "header":
				if headerSeen || credentialsSeen {
					return Ticket{}, ErrTicketInvalid
				}
				headerSeen = true
				parsed, err := readTicketHeader(decoder, &ticket)
				if err != nil {
					return Ticket{}, err
				}
				header = parsed
			case "credentials":
				if credentialsSeen || !headerSeen {
					return Ticket{}, ErrTicketInvalid
				}
				credentialsSeen = true
				if err := readTicketCredentials(decoder, &ticket); err != nil {
					return Ticket{}, err
				}
			default:
				return Ticket{}, ErrTicketInvalid
			}
		case xml.EndElement:
			if element.Name.Local != "loginTicketResponse" || !headerSeen || !credentialsSeen {
				return Ticket{}, ErrTicketInvalid
			}
			if err := ensureTicketEnd(decoder); err != nil {
				return Ticket{}, err
			}
			return validateTicket(ticket, header, expected, now, requestedAt, skew)
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return Ticket{}, ErrTicketInvalid
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func readTicketHeader(decoder *xml.Decoder, ticket *Ticket) (ticketHeader, error) {
	order := []string{"source", "destination", "uniqueId", "generationTime", "expirationTime"}
	index := 0
	var header ticketHeader
	for {
		token, err := decoder.Token()
		if err != nil {
			return ticketHeader{}, ErrTicketInvalid
		}
		switch element := token.(type) {
		case xml.StartElement:
			if index >= len(order) || element.Name.Local != order[index] {
				return ticketHeader{}, ErrTicketInvalid
			}
			index++
			text, err := readTicketText(decoder, element)
			if err != nil {
				return ticketHeader{}, err
			}
			switch element.Name.Local {
			case "source":
				header.Source = strings.TrimSpace(text)
			case "destination":
				header.Destination = strings.TrimSpace(text)
			case "uniqueId":
				value, err := strconv.ParseUint(strings.TrimSpace(text), 10, 32)
				if err != nil || value == 0 {
					return ticketHeader{}, ErrTicketInvalid
				}
				ticket.UniqueID = uint32(value)
			case "generationTime":
				value, err := parseTicketTime(text)
				if err != nil {
					return ticketHeader{}, ErrTicketInvalid
				}
				ticket.GenerationTime = value
			case "expirationTime":
				value, err := parseTicketTime(text)
				if err != nil {
					return ticketHeader{}, ErrTicketInvalid
				}
				ticket.ExpirationTime = value
			}
		case xml.EndElement:
			if element.Name.Local != "header" || index != len(order) {
				return ticketHeader{}, ErrTicketInvalid
			}
			return header, nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return ticketHeader{}, ErrTicketInvalid
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func readTicketCredentials(decoder *xml.Decoder, ticket *Ticket) error {
	order := []string{"token", "sign"}
	index := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return ErrTicketInvalid
		}
		switch element := token.(type) {
		case xml.StartElement:
			if index >= len(order) || element.Name.Local != order[index] {
				return ErrTicketInvalid
			}
			index++
			text, err := readTicketText(decoder, element)
			if err != nil {
				return err
			}
			value := []byte(strings.TrimSpace(text))
			if element.Name.Local == "token" {
				ticket.Token = value
			} else {
				ticket.Sign = value
			}
		case xml.EndElement:
			if element.Name.Local != "credentials" || index != len(order) {
				return ErrTicketInvalid
			}
			return nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return ErrTicketInvalid
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func validateTicket(ticket Ticket, header ticketHeader, expected ticketExpectation, now, requestedAt time.Time, skew time.Duration) (Ticket, error) {
	if ticket.UniqueID != expected.UniqueID {
		return Ticket{}, ErrTicketInvalid
	}
	if len(ticket.Token) == 0 || len(ticket.Token) > maxTokenLength ||
		len(ticket.Sign) == 0 || len(ticket.Sign) > maxSignLength {
		return Ticket{}, ErrTicketInvalid
	}
	expectedSource, err := destinationFor(expected.ARCAEnvironment)
	if err != nil {
		return Ticket{}, ErrTicketInvalid
	}
	if !dnEquivalent(header.Source, expectedSource) {
		return Ticket{}, ErrTicketInvalid
	}
	if !dnMatchesCertificate(header.Destination, expected.Certificate) {
		return Ticket{}, ErrTicketInvalid
	}
	if ticket.GenerationTime.After(now.Add(skew)) {
		return Ticket{}, ErrTicketInvalid
	}
	if ticket.GenerationTime.Before(requestedAt.Add(-maxTRAHistory)) {
		return Ticket{}, ErrTicketInvalid
	}
	if !ticket.ExpirationTime.After(now) {
		return Ticket{}, ErrTicketExpired
	}
	if !ticket.ExpirationTime.After(ticket.GenerationTime) {
		return Ticket{}, ErrTicketInvalid
	}
	if ticket.ExpirationTime.Sub(ticket.GenerationTime) > maxTicketValidity {
		return Ticket{}, ErrTicketInvalid
	}
	return ticket.clone(), nil
}

func parseTicketTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, err
	}
	return parsed, nil
}

func nextTicketStart(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			return element, nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return xml.StartElement{}, errors.New("unexpected text")
			}
		case xml.EndElement:
			return xml.StartElement{}, errors.New("unexpected end element")
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func readTicketText(decoder *xml.Decoder, start xml.StartElement) (string, error) {
	var builder strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", ErrTicketInvalid
		}
		switch element := token.(type) {
		case xml.CharData:
			builder.Write(element)
		case xml.EndElement:
			if element.Name.Local != start.Name.Local {
				return "", ErrTicketInvalid
			}
			return builder.String(), nil
		default:
			return "", ErrTicketInvalid
		}
	}
}

func ensureTicketEnd(decoder *xml.Decoder) error {
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrTicketInvalid
		}
		switch element := token.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return ErrTicketInvalid
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		default:
			return ErrTicketInvalid
		}
	}
}

// dnPair is one attribute of a distinguished name.
type dnPair struct {
	key   string
	value string
}

// parseDN parses the conservative subset of RFC 2253 that WSAA uses. Escaping
// and quoting are rejected: if the name cannot be compared without doubt, the
// ticket is rejected.
func parseDN(value string) ([]dnPair, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("empty DN")
	}
	if strings.ContainsAny(value, "\\\"") {
		return nil, errors.New("unsupported DN encoding")
	}
	seen := make(map[string]bool, 5)
	pairs := make([]dnPair, 0, 5)
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		index := strings.Index(part, "=")
		if index <= 0 {
			return nil, errors.New("invalid DN attribute")
		}
		key := strings.ToLower(strings.TrimSpace(part[:index]))
		attributeValue := strings.TrimSpace(part[index+1:])
		if key == "" || attributeValue == "" {
			return nil, errors.New("invalid DN attribute")
		}
		if seen[key] && key != "ou" {
			return nil, errors.New("duplicate DN attribute")
		}
		seen[key] = true
		pairs = append(pairs, dnPair{key: key, value: attributeValue})
	}
	return pairs, nil
}

// dnEquivalent compares two distinguished names without depending on the order
// of the attributes or on the case of the keys and values.
func dnEquivalent(left, right string) bool {
	leftPairs, err := parseDN(left)
	if err != nil {
		return false
	}
	rightPairs, err := parseDN(right)
	if err != nil || len(leftPairs) != len(rightPairs) {
		return false
	}
	used := make([]bool, len(rightPairs))
	for _, pair := range leftPairs {
		found := false
		for index, other := range rightPairs {
			if used[index] || pair.key != other.key {
				continue
			}
			if strings.EqualFold(pair.value, other.value) {
				used[index] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// dnMatchesCertificate compares the ticket destination with the subject of the
// signing certificate. It requires CN and serialNumber and rejects any other
// attribute that does not match the certificate.
func dnMatchesCertificate(value string, certificate *x509.Certificate) bool {
	if certificate == nil {
		return false
	}
	pairs, err := parseDN(value)
	if err != nil {
		return false
	}
	subject := certificate.Subject
	if strings.TrimSpace(subject.CommonName) == "" || strings.TrimSpace(subject.SerialNumber) == "" {
		return false
	}
	hasCN, hasSerial := false, false
	for _, pair := range pairs {
		switch pair.key {
		case "cn":
			hasCN = true
			if !strings.EqualFold(strings.TrimSpace(pair.value), strings.TrimSpace(subject.CommonName)) {
				return false
			}
		case "serialnumber":
			hasSerial = true
			left, leftOK := cuitDigits(pair.value)
			right, rightOK := cuitDigits(subject.SerialNumber)
			if !leftOK || !rightOK || left != right {
				return false
			}
		case "o":
			if len(subject.Organization) != 1 ||
				!strings.EqualFold(strings.TrimSpace(pair.value), strings.TrimSpace(subject.Organization[0])) {
				return false
			}
		case "c":
			if len(subject.Country) != 1 ||
				!strings.EqualFold(strings.TrimSpace(pair.value), strings.TrimSpace(subject.Country[0])) {
				return false
			}
		case "ou":
			matched := false
			for _, unit := range subject.OrganizationalUnit {
				if strings.EqualFold(strings.TrimSpace(pair.value), strings.TrimSpace(unit)) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		default:
			return false
		}
	}
	return hasCN && hasSerial
}

// certificateCUIT extracts the issuer CUIT from the certificate subject.
func certificateCUIT(certificate *x509.Certificate) (string, error) {
	if certificate == nil {
		return "", ErrInvalidRequest
	}
	digits, ok := cuitDigits(certificate.Subject.SerialNumber)
	if !ok {
		return "", ErrInvalidRequest
	}
	return digits, nil
}

// cuitDigits accepts "CUIT 20123456789", "20123456789" and "20-12345678-9".
func cuitDigits(value string) (string, bool) {
	normalized := strings.ToUpper(strings.TrimSpace(value))
	normalized = strings.TrimSpace(strings.TrimPrefix(normalized, "CUIT"))
	normalized = strings.NewReplacer(" ", "", "-", "").Replace(normalized)
	if len(normalized) != 11 {
		return "", false
	}
	for _, digit := range normalized {
		if digit < '0' || digit > '9' {
			return "", false
		}
	}
	return normalized, true
}
