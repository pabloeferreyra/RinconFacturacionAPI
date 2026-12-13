package wsaa

import (
	"errors"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa/soap"
)

var (
	// ErrInvalidRequest rejects missing or inconsistent input.
	ErrInvalidRequest = errors.New("wsaa: invalid request")
	// ErrAuthorityLost reports a failed reauthorization callback.
	ErrAuthorityLost = errors.New("wsaa: execution authority is lost")
	// ErrTicketInvalid rejects a ticket that does not match its request.
	ErrTicketInvalid = errors.New("wsaa: invalid access ticket")
	// ErrTicketExpired rejects an expired ticket.
	ErrTicketExpired = errors.New("wsaa: access ticket expired")
	// ErrAlreadyAuthenticated reports coe.alreadyAuthenticated. No ticket is
	// recovered and no retry is allowed.
	ErrAlreadyAuthenticated = errors.New("wsaa: a valid ticket already exists")
	// ErrOutcomeUnknown mirrors soap.ErrOutcomeUnknown. The request may have
	// created a ticket, so it is never treated as a rejection.
	ErrOutcomeUnknown = soap.ErrOutcomeUnknown
)
