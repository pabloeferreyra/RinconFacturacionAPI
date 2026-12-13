// Package soap implements the SOAP 1.1 transport for WSFEv1.
package soap

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrUnsupportedEnvironment = errors.New("wsfev1 soap: unsupported environment")
	ErrInvalidOperation       = errors.New("wsfev1 soap: invalid operation")
	ErrInvalidAuth            = errors.New("wsfev1 soap: invalid authentication")
	ErrSerialization          = errors.New("wsfev1 soap: serialization error")
	ErrTransport              = errors.New("wsfev1 soap: transport failure")
	ErrTLS                    = errors.New("wsfev1 soap: TLS failure")
	ErrTimeout                = errors.New("wsfev1 soap: request timeout")
	ErrOutcomeUnknown         = errors.New("wsfev1 soap: outcome unknown")
	ErrHTTPStatus             = errors.New("wsfev1 soap: unexpected HTTP status")
	ErrMalformedResponse      = errors.New("wsfev1 soap: malformed response")
	ErrResponseTooLarge       = errors.New("wsfev1 soap: response too large")
	ErrFault                  = errors.New("wsfev1 soap: SOAP fault")
)

// Fault is one SOAP 1.1 Fault.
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
