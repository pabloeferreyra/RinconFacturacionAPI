package soap

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
)

const (
	defaultTotalTimeout   = 30 * time.Second
	defaultConnectTimeout = 5 * time.Second
	maxResponseBytes      = 1 << 20

	soapNamespace = "http://schemas.xmlsoap.org/soap/envelope/"
	bizNamespace  = "http://ar.gov.afip.dif.FEV1/"
	contentType   = "text/xml; charset=utf-8"
)

var operationNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)

// Auth carries the WSAA ticket data needed by WSFEv1.
type Auth struct {
	Token string
	Sign  string
	Cuit  string
}

// Config configures one client.
type Config struct {
	TotalTimeout   time.Duration
	ConnectTimeout time.Duration
	MaxResponse    int64
	HTTPClient     *http.Client
	// Endpoints is optional and reserved for tests with a simulated server.
	Endpoints map[wsaa.ARCAEnvironment]string
}

// Client sends WSFEv1 SOAP 1.1 requests. It does not obtain tickets.
type Client struct {
	totalTimeout time.Duration
	maxResponse  int64
	http         *http.Client
	endpoints    map[wsaa.ARCAEnvironment]string
}

// NewClient builds a reusable client.
func NewClient(config Config) (*Client, error) {
	total := config.TotalTimeout
	if total <= 0 {
		total = defaultTotalTimeout
	}
	connect := config.ConnectTimeout
	if connect <= 0 {
		connect = defaultConnectTimeout
	}
	limit := config.MaxResponse
	if limit <= 0 {
		limit = maxResponseBytes
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		transport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   connect,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   connect,
			ResponseHeaderTimeout: total,
			ForceAttemptHTTP2:     true,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
		httpClient = &http.Client{Transport: transport}
	}
	return &Client{
		totalTimeout: total,
		maxResponse:  limit,
		http:         httpClient,
		endpoints:    config.Endpoints,
	}, nil
}

// endpointFor resolves the endpoint, allowing a test override.
func (c *Client) endpointFor(environment wsaa.ARCAEnvironment) (string, error) {
	if c.endpoints != nil {
		if endpoint, ok := c.endpoints[environment]; ok && strings.TrimSpace(endpoint) != "" {
			parsed, err := url.Parse(strings.TrimSpace(endpoint))
			if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
				return "", ErrInvalidOperation
			}
			return parsed.String(), nil
		}
	}
	return endpointFor(environment)
}

// Call executes one WSFEv1 operation and returns the XML of the response body.
func (c *Client) Call(ctx context.Context, environment wsaa.ARCAEnvironment, operation string, params []byte, auth Auth) ([]byte, error) {
	if c == nil || c.http == nil {
		return nil, fmt.Errorf("%w: client is not configured", ErrInvalidOperation)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalidOperation)
	}
	endpoint, err := c.endpointFor(environment)
	if err != nil {
		return nil, err
	}
	if !operationNamePattern.MatchString(operation) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidOperation, operation)
	}
	if err := validateAuth(auth); err != nil {
		return nil, err
	}
	if len(params) > 0 {
		if err := validateXMLFragment(params); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSerialization, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	body, err := marshalRequest(operation, params, auth)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSerialization, err)
	}

	requestCtx, cancel := context.WithTimeout(ctx, c.totalTimeout)
	defer cancel()

	var wrote atomic.Bool
	requestCtx = httptrace.WithClientTrace(requestCtx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				wrote.Store(true)
			}
		},
	})

	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSerialization, err)
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("SOAPAction", bizNamespace+operation)

	response, err := c.http.Do(request)
	if err != nil {
		return nil, classifyRequestError(ctx, requestCtx, wrote.Load(), err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		data, readErr := io.ReadAll(io.LimitReader(response.Body, c.maxResponse+1))
		if readErr == nil && int64(len(data)) <= c.maxResponse {
			if _, parseErr := parseEnvelope(data); parseErr != nil {
				var fault *Fault
				if errors.As(parseErr, &fault) {
					return nil, parseErr
				}
			}
		}
		return nil, fmt.Errorf("%w: %d", ErrHTTPStatus, response.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, c.maxResponse+1))
	if err != nil {
		if requestCtx.Err() != nil {
			return nil, errors.Join(ErrOutcomeUnknown, contextError(ctx, requestCtx))
		}
		return nil, fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
	}
	if int64(len(data)) > c.maxResponse {
		return nil, ErrResponseTooLarge
	}
	return parseEnvelope(data)
}

func endpointFor(environment wsaa.ARCAEnvironment) (string, error) {
	switch environment {
	case wsaa.ARCAEnvironmentSandbox:
		return "https://wswhomo.afip.gov.ar/wsfev1/service.asmx", nil
	case wsaa.ARCAEnvironmentProduction:
		return "https://servicios1.afip.gov.ar/wsfev1/service.asmx", nil
	default:
		return "", ErrUnsupportedEnvironment
	}
}

func validateAuth(auth Auth) error {
	if strings.TrimSpace(auth.Token) == "" || strings.TrimSpace(auth.Sign) == "" {
		return ErrInvalidAuth
	}
	if len(auth.Cuit) != 11 {
		return ErrInvalidAuth
	}
	for _, digit := range auth.Cuit {
		if digit < '0' || digit > '9' {
			return ErrInvalidAuth
		}
	}
	return nil
}

func validateXMLFragment(data []byte) error {
	wrapped := append([]byte("<root>"), append(append([]byte(nil), data...), []byte("</root>")...)...)
	decoder := xml.NewDecoder(bytes.NewReader(wrapped))
	decoder.Strict = true
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		_ = token
	}
}

func marshalRequest(operation string, params []byte, auth Auth) ([]byte, error) {
	type authElement struct {
		XMLName xml.Name `xml:"ar:Auth"`
		Token   string   `xml:"ar:Token"`
		Sign    string   `xml:"ar:Sign"`
		Cuit    string   `xml:"ar:Cuit"`
	}
	type operationElement struct {
		XMLName xml.Name
		Auth    authElement `xml:"ar:Auth"`
		Params  []byte      `xml:",innerxml"`
	}
	type bodyElement struct {
		Operation operationElement `xml:"-"`
	}
	type envelope struct {
		XMLName   xml.Name
		SoapNS    string `xml:"xmlns:soap,attr"`
		BizNS     string `xml:"xmlns:ar,attr"`
		DefaultNS string `xml:"xmlns,attr"`
		Body      struct {
			Content []byte `xml:",innerxml"`
		} `xml:"soap:Body"`
	}

	op := operationElement{
		XMLName: xml.Name{Local: "ar:" + operation},
		Auth: authElement{
			Token: auth.Token,
			Sign:  auth.Sign,
			Cuit:  auth.Cuit,
		},
		Params: params,
	}
	opBytes, err := xml.Marshal(op)
	if err != nil {
		return nil, err
	}
	request := envelope{
		SoapNS:    soapNamespace,
		BizNS:     bizNamespace,
		DefaultNS: bizNamespace,
	}
	request.XMLName = xml.Name{Local: "soap:Envelope"}
	request.Body.Content = opBytes
	payload, err := xml.Marshal(request)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), payload...), nil
}

func contextError(parent, request context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if errors.Is(request.Err(), context.Canceled) {
		return context.Canceled
	}
	return context.DeadlineExceeded
}

func classifyRequestError(parent, request context.Context, wrote bool, err error) error {
	var certificateErr *tls.CertificateVerificationError
	var hostnameErr x509.HostnameError
	var authorityErr x509.UnknownAuthorityError
	var headerErr tls.RecordHeaderError
	if errors.As(err, &certificateErr) || errors.As(err, &hostnameErr) ||
		errors.As(err, &authorityErr) || errors.As(err, &headerErr) {
		return fmt.Errorf("%w: %v", ErrTLS, err)
	}

	contextErr := parent.Err()
	if contextErr == nil && request.Err() != nil {
		if errors.Is(request.Err(), context.Canceled) {
			contextErr = context.Canceled
		} else {
			contextErr = context.DeadlineExceeded
		}
	}
	var netErr net.Error
	timedOut := errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout())

	switch {
	case contextErr != nil:
		if wrote {
			return errors.Join(ErrOutcomeUnknown, contextErr)
		}
		if errors.Is(contextErr, context.Canceled) {
			return contextErr
		}
		return fmt.Errorf("%w: %w", ErrTimeout, contextErr)
	case timedOut:
		if wrote {
			return fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
		}
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	case wrote:
		return fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
	}

	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "tls") || strings.Contains(lower, "x509") {
		return fmt.Errorf("%w: %v", ErrTLS, err)
	}
	return fmt.Errorf("%w: %v", ErrTransport, err)
}

func malformed(cause error) error {
	if cause == nil {
		return ErrMalformedResponse
	}
	return fmt.Errorf("%w: %v", ErrMalformedResponse, cause)
}

func parseEnvelope(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, malformed(nil)
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true

	root, err := nextStart(decoder)
	if err != nil || root.Name.Local != "Envelope" {
		return nil, malformed(err)
	}

	bodyCount := 0
	var payload []byte
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, malformed(err)
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "Header":
				if err := decoder.Skip(); err != nil {
					return nil, malformed(err)
				}
			case "Body":
				bodyCount++
				if bodyCount > 1 {
					return nil, malformed(nil)
				}
				payload, err = parseBodyContent(decoder)
				if err != nil {
					return nil, err
				}
				if err := expectEnd(decoder, "Body"); err != nil {
					return nil, err
				}
			default:
				return nil, malformed(nil)
			}
		case xml.EndElement:
			if element.Name.Local != "Envelope" || bodyCount != 1 || payload == nil {
				return nil, malformed(nil)
			}
			if err := ensureEnd(decoder); err != nil {
				return nil, err
			}
			return payload, nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return nil, malformed(nil)
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func parseBodyContent(decoder *xml.Decoder) ([]byte, error) {
	start, err := nextStart(decoder)
	if err != nil {
		return nil, malformed(err)
	}
	switch start.Name.Local {
	case "Fault":
		return nil, parseFault(decoder)
	default:
		// Reconstruct the operation response element as well-formed XML.
		var buffer bytes.Buffer
		encoder := xml.NewEncoder(&buffer)
		depth := 0
		// Encode the start element that nextStart already consumed.
		if err := encoder.EncodeToken(start); err != nil {
			return nil, malformed(err)
		}
		depth = 1
		for depth > 0 {
			token, err := decoder.Token()
			if err != nil {
				return nil, malformed(err)
			}
			if err := encoder.EncodeToken(token); err != nil {
				return nil, malformed(err)
			}
			switch token.(type) {
			case xml.StartElement:
				depth++
			case xml.EndElement:
				depth--
			}
		}
		if err := encoder.Flush(); err != nil {
			return nil, malformed(err)
		}
		return buffer.Bytes(), nil
	}
}

func parseFault(decoder *xml.Decoder) error {
	fault := Fault{}
	seen := make(map[string]bool, 3)
	for {
		token, err := decoder.Token()
		if err != nil {
			return malformed(err)
		}
		switch element := token.(type) {
		case xml.StartElement:
			name := element.Name.Local
			if seen[name] {
				return malformed(nil)
			}
			seen[name] = true
			switch name {
			case "faultcode", "faultstring":
				text, err := readText(decoder, element)
				if err != nil {
					return err
				}
				if name == "faultcode" {
					fault.Code = text
				} else {
					fault.Message = text
				}
			case "detail":
				var detail struct {
					Inner string `xml:",innerxml"`
				}
				if err := decoder.DecodeElement(&detail, &element); err != nil {
					return malformed(err)
				}
				fault.Detail = detail.Inner
			default:
				return malformed(nil)
			}
		case xml.EndElement:
			if element.Name.Local != "Fault" {
				return malformed(nil)
			}
			fault.Code = normalizeFaultCode(fault.Code, fault.Message)
			return &fault
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return malformed(nil)
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		}
	}
}

func normalizeFaultCode(code, message string) string {
	candidate := strings.TrimSpace(code)
	if index := strings.LastIndex(candidate, ":"); index >= 0 {
		candidate = strings.TrimSpace(candidate[index+1:])
	}
	if isWSAAErrorCode(candidate) {
		return candidate
	}
	message = strings.TrimSpace(message)
	if index := strings.IndexAny(message, ": "); index > 0 {
		candidate = message[:index]
		if isWSAAErrorCode(candidate) {
			return candidate
		}
	}
	return candidate
}

func isWSAAErrorCode(value string) bool {
	for _, prefix := range []string{"coe.", "cms.", "xml.", "wsn.", "wsaa."} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func nextStart(decoder *xml.Decoder) (xml.StartElement, error) {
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

func readText(decoder *xml.Decoder, start xml.StartElement) (string, error) {
	var builder strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", malformed(err)
		}
		switch element := token.(type) {
		case xml.CharData:
			builder.Write(element)
		case xml.EndElement:
			if element.Name.Local != start.Name.Local {
				return "", malformed(nil)
			}
			return builder.String(), nil
		default:
			return "", malformed(nil)
		}
	}
}

func expectEnd(decoder *xml.Decoder, name string) error {
	for {
		token, err := decoder.Token()
		if err != nil {
			return malformed(err)
		}
		switch element := token.(type) {
		case xml.EndElement:
			if element.Name.Local != name {
				return malformed(nil)
			}
			return nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return malformed(nil)
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		default:
			return malformed(nil)
		}
	}
}

func ensureEnd(decoder *xml.Decoder) error {
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return malformed(err)
		}
		switch element := token.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return malformed(nil)
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		default:
			return malformed(nil)
		}
	}
}
