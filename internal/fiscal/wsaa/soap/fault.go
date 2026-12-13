package soap

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidConfig rejects an unusable client configuration.
	ErrInvalidConfig = errors.New("soap: invalid configuration")
	// ErrHTTPStatus reports a non-200 HTTP response.
	ErrHTTPStatus = errors.New("soap: unexpected HTTP status")
	// ErrTLS reports a TLS handshake or certificate validation failure.
	ErrTLS = errors.New("soap: TLS failure")
	// ErrTransport reports a transport failure before the request was sent.
	ErrTransport = errors.New("soap: transport failure")
	// ErrTimeout reports a timeout before the request was sent.
	ErrTimeout = errors.New("soap: request timeout")
	// ErrOutcomeUnknown reports a failure after the request was sent. WSAA may
	// have created a ticket. Never treat it as a rejection and never retry
	// automatically.
	ErrOutcomeUnknown = errors.New("soap: outcome unknown")
	// ErrMalformedResponse reports invalid or unexpected response XML.
	ErrMalformedResponse = errors.New("soap: malformed response")
	// ErrResponseTooLarge reports a response over the configured limit.
	ErrResponseTooLarge = errors.New("soap: response too large")
	// ErrFault is the base error of a SOAP Fault.
	ErrFault = errors.New("soap: SOAP fault")
)

// Fault is one SOAP Fault returned by WSAA.
type Fault struct {
	Code    string
	Message string
	Detail  string
}

func (f *Fault) Error() string {
	if f == nil {
		return ErrFault.Error()
	}
	if f.Code == "" {
		return fmt.Sprintf("%s: %s", ErrFault, truncate(f.Message))
	}
	return fmt.Sprintf("%s: %s: %s", ErrFault, f.Code, truncate(f.Message))
}

func (f *Fault) Unwrap() error { return ErrFault }

const maxFaultText = 512

func truncate(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= maxFaultText {
		return value
	}
	return value[:maxFaultText]
}

// normalizeFaultCode returns the WSAA error code. WSAA may send it in the
// faultcode (with a namespace prefix) or as the first token of the
// faultstring.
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
