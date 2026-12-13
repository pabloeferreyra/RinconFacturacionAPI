// Package soap implements the minimal SOAP 1.1 client for the WSAA loginCms
// operation. It only moves bytes: it does not build the TRA, sign the CMS or
// validate the ticket.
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
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultTotalTimeout   = 30 * time.Second
	defaultConnectTimeout = 5 * time.Second
	maxResponseBytes      = 1 << 20
	contentType           = "text/xml; charset=utf-8"
	wsaaNamespace         = "http://wsaa.view.sua.dvadac.desein.afip.gov"
)

// Config configures one client. Endpoint is fixed by the caller and must use
// HTTPS with certificate and hostname validation.
type Config struct {
	Endpoint       string
	TotalTimeout   time.Duration
	ConnectTimeout time.Duration
	MaxResponse    int64
	// HTTPClient is optional. Tests use it to trust a local HTTPS server. A nil
	// value creates the default client with the timeouts above.
	HTTPClient *http.Client
}

// Client sends one WSAA loginCms request.
type Client struct {
	endpoint     string
	totalTimeout time.Duration
	maxResponse  int64
	http         *http.Client
}

// NewClient validates the configuration and builds the client.
func NewClient(config Config) (*Client, error) {
	endpoint, err := url.Parse(strings.TrimSpace(config.Endpoint))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil {
		return nil, fmt.Errorf("%w: endpoint must be an HTTPS URL", ErrInvalidConfig)
	}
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
		endpoint:     endpoint.String(),
		totalTimeout: total,
		maxResponse:  limit,
		http:         httpClient,
	}, nil
}

// Login sends the Base64 CMS to WSAA and returns the XML content of
// loginCmsReturn.
//
// Every transport error is classified. A timeout or cancellation after the
// request was written returns ErrOutcomeUnknown joined with the context error:
// WSAA may have created a ticket. Callers must not retry automatically.
func (c *Client) Login(ctx context.Context, cmsBase64 string) ([]byte, error) {
	if c == nil || c.http == nil {
		return nil, fmt.Errorf("%w: client is not configured", ErrInvalidConfig)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalidConfig)
	}
	if strings.TrimSpace(cmsBase64) == "" {
		return nil, fmt.Errorf("%w: empty CMS", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := marshalRequest(cmsBase64)
	if err != nil {
		return nil, fmt.Errorf("%w: build request", ErrInvalidConfig)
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

	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("SOAPAction", "")

	response, err := c.http.Do(request)
	if err != nil {
		return nil, classifyRequestError(ctx, requestCtx, wrote.Load(), err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		// WSAA reports most faults with HTTP 500. Parse the body before
		// discarding it so the caller sees the WSAA error code.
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

	// The remaining handshake failures do not carry the typed x509 errors.
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "tls") || strings.Contains(lower, "x509") {
		return fmt.Errorf("%w: %v", ErrTLS, err)
	}
	return fmt.Errorf("%w: %v", ErrTransport, err)
}

func marshalRequest(cmsBase64 string) ([]byte, error) {
	type loginCms struct {
		In0 string `xml:"tns:in0"`
	}
	type loginBody struct {
		Login loginCms `xml:"tns:loginCms"`
	}
	type envelope struct {
		XMLName xml.Name  `xml:"soapenv:Envelope"`
		SoapEnv string    `xml:"xmlns:soapenv,attr"`
		Tns     string    `xml:"xmlns:tns,attr"`
		Body    loginBody `xml:"soapenv:Body"`
	}
	request := envelope{
		SoapEnv: "http://schemas.xmlsoap.org/soap/envelope/",
		Tns:     wsaaNamespace,
	}
	request.Body.Login.In0 = cmsBase64
	payload, err := xml.Marshal(request)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), payload...), nil
}

func malformed(cause error) error {
	if cause == nil {
		return ErrMalformedResponse
	}
	return fmt.Errorf("%w: %v", ErrMalformedResponse, cause)
}

// parseEnvelope extracts the loginCmsReturn payload. The SOAP structure is
// checked element by element: one Envelope, one Body, one expected operation
// result or Fault, and no duplicates.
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

	var payload []byte
	bodyCount := 0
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
				payload, err = parseBody(decoder)
				if err != nil {
					return nil, err
				}
			default:
				return nil, malformed(nil)
			}
		case xml.EndElement:
			if element.Name.Local != "Envelope" || bodyCount != 1 {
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

func parseBody(decoder *xml.Decoder) ([]byte, error) {
	payload, err := parseBodyContent(decoder)
	if err != nil {
		return nil, err
	}
	if err := expectEnd(decoder, "Body"); err != nil {
		return nil, err
	}
	return payload, nil
}

func parseBodyContent(decoder *xml.Decoder) ([]byte, error) {
	start, err := nextStart(decoder)
	if err != nil {
		return nil, malformed(err)
	}
	switch start.Name.Local {
	case "Fault":
		return nil, parseFault(decoder)
	case "loginCmsResponse":
		var payload []byte
		count := 0
		for {
			token, err := decoder.Token()
			if err != nil {
				return nil, malformed(err)
			}
			switch element := token.(type) {
			case xml.StartElement:
				if element.Name.Local != "loginCmsReturn" || count > 0 {
					return nil, malformed(nil)
				}
				count++
				text, err := readText(decoder, element)
				if err != nil {
					return nil, err
				}
				if strings.TrimSpace(text) == "" {
					return nil, malformed(nil)
				}
				payload = []byte(text)
			case xml.EndElement:
				if element.Name.Local != "loginCmsResponse" || count != 1 {
					return nil, malformed(nil)
				}
				return payload, nil
			case xml.CharData:
				if len(bytes.TrimSpace(element)) != 0 {
					return nil, malformed(nil)
				}
			case xml.Comment, xml.ProcInst, xml.Directive:
			}
		}
	default:
		return nil, malformed(nil)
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

// expectEnd consumes only whitespace and comments until the end element with
// the given local name.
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
