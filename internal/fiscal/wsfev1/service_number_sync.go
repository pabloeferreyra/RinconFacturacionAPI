package wsfev1

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

// WSFEv1Client is the transport used to call WSFEv1. The existing SOAP client
// implements it, but tests may supply a fake implementation.
type WSFEv1Client interface {
	Call(ctx context.Context, environment wsaa.ARCAEnvironment, operation string, params []byte, auth soap.Auth) ([]byte, error)
}

// NumberSynchronizationRequest carries the fiscal scope and the WSAA ticket.
type NumberSynchronizationRequest struct {
	IssuerCUIT      string
	Environment     wsaa.ARCAEnvironment
	ARCAEnvironment wsaa.ARCAEnvironment
	PosNumber       int
	PtoVta          int
	CbteType        int
	CbteTipo        int
	Identity        issuance.NumberSequenceIdentity
	Auth            soap.Auth
	Token           string
	Sign            string
	CUIT            string
}

func (r NumberSynchronizationRequest) normalize() (issuance.NumberSequenceIdentity, soap.Auth, error) {
	identity := r.Identity
	if identity.IssuerCUIT == "" {
		identity.IssuerCUIT = strings.TrimSpace(r.IssuerCUIT)
	}
	if identity.ARCAEnvironment == "" {
		if r.Environment != "" {
			identity.ARCAEnvironment = r.Environment
		} else {
			identity.ARCAEnvironment = r.ARCAEnvironment
		}
	}
	if identity.PosNumber == 0 {
		if r.PosNumber != 0 {
			identity.PosNumber = r.PosNumber
		} else {
			identity.PosNumber = r.PtoVta
		}
	}
	if identity.CbteType == 0 {
		if r.CbteType != 0 {
			identity.CbteType = r.CbteType
		} else {
			identity.CbteType = r.CbteTipo
		}
	}
	if err := validateNumberSequenceIdentity(identity); err != nil {
		return issuance.NumberSequenceIdentity{}, soap.Auth{}, err
	}
	auth := r.Auth
	if strings.TrimSpace(auth.Token) == "" {
		auth.Token = strings.TrimSpace(r.Token)
	}
	if strings.TrimSpace(auth.Sign) == "" {
		auth.Sign = strings.TrimSpace(r.Sign)
	}
	if strings.TrimSpace(auth.Cuit) == "" {
		if strings.TrimSpace(r.CUIT) != "" {
			auth.Cuit = strings.TrimSpace(r.CUIT)
		} else {
			auth.Cuit = identity.IssuerCUIT
		}
	}
	if strings.TrimSpace(auth.Token) == "" || strings.TrimSpace(auth.Sign) == "" {
		return issuance.NumberSequenceIdentity{}, soap.Auth{}, soap.ErrInvalidAuth
	}
	if len(auth.Cuit) != 11 {
		return issuance.NumberSequenceIdentity{}, soap.Auth{}, soap.ErrInvalidAuth
	}
	for _, digit := range auth.Cuit {
		if digit < '0' || digit > '9' {
			return issuance.NumberSequenceIdentity{}, soap.Auth{}, soap.ErrInvalidAuth
		}
	}
	return identity, auth, nil
}

// NumberSynchronizationResult describes the outcome of one sync.
type NumberSynchronizationResult struct {
	ARCANumber          int64
	PreviousAuthorized  int64
	ResultingAuthorized int64
	Updated             bool
	Inconsistent        bool
}

func (r *NumberSynchronizationResult) fill(arca, previous, resulting int64, updated, inconsistent bool) {
	r.ARCANumber = arca
	r.PreviousAuthorized = previous
	r.ResultingAuthorized = resulting
	r.Updated = updated
	r.Inconsistent = inconsistent
}

// NumberSynchronizationService synchronizes the local numbering sequence with
// the last number authorized by ARCA.
type NumberSynchronizationService struct {
	pool    *pgxpool.Pool
	numbers *issuance.NumberSequenceRepository
	client  WSFEv1Client
}

// NewNumberSynchronizationService builds the service. A nil client builds the
// default WSFEv1 SOAP client.
func NewNumberSynchronizationService(pool *pgxpool.Pool, client ...WSFEv1Client) (*NumberSynchronizationService, error) {
	if pool == nil {
		return nil, fmt.Errorf("number synchronization service is not configured")
	}
	var chosen WSFEv1Client
	if len(client) > 0 && client[0] != nil {
		chosen = client[0]
	} else {
		soapClient, err := soap.NewClient(soap.Config{})
		if err != nil {
			return nil, fmt.Errorf("build WSFEv1 client: %w", err)
		}
		chosen = soapClient
	}
	return &NumberSynchronizationService{
		pool:    pool,
		numbers: issuance.NewNumberSequenceRepository(),
		client:  chosen,
	}, nil
}

// Aliases for constructor name compatibility.

// Errors exposed by the sync service.
var (
	ErrOutcomeUnknown        = soap.ErrOutcomeUnknown
	ErrNumberingInconsistent = errors.New("wsfev1: invoice number sequence is inconsistent with ARCA")
	ErrInvalidARCAResponse   = errors.New("wsfev1: invalid ARCA response")
	ErrARCARejected          = errors.New("wsfev1: ARCA rejected the request")
)

// Synchronize performs one synchronization. It accepts either a
// NumberSynchronizationRequest, an issuance.NumberSequenceIdentity with a
// soap.Auth, or the individual fiscal fields followed by a soap.Auth.
func (s *NumberSynchronizationService) Synchronize(ctx context.Context, args ...any) (NumberSynchronizationResult, error) {
	return s.synchronize(ctx, args...)
}

// Aliases for method name compatibility.

func (s *NumberSynchronizationService) synchronize(ctx context.Context, args ...any) (NumberSynchronizationResult, error) {
	result := NumberSynchronizationResult{}
	if s == nil || s.pool == nil {
		return result, fmt.Errorf("number synchronization service is not configured")
	}
	if ctx == nil {
		return result, fmt.Errorf("number synchronization service: nil context")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	req, err := parseSyncArgs(args)
	if err != nil {
		return result, err
	}
	identity, auth, err := req.normalize()
	if err != nil {
		return result, err
	}

	params, err := BuildFECompUltimoAutorizadoRequest(FECompUltimoAutorizadoRequest{
		PtoVta:   identity.PosNumber,
		CbteTipo: identity.CbteType,
	})
	if err != nil {
		return result, fmt.Errorf("%w: %v", soap.ErrSerialization, err)
	}

	raw, err := s.client.Call(ctx, identity.ARCAEnvironment, "FECompUltimoAutorizado", params, auth)
	if err != nil {
		if errors.Is(err, soap.ErrOutcomeUnknown) {
			return result, fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
		}
		return result, err
	}

	response, err := ParseFECompUltimoAutorizadoResponse(raw)
	if err != nil {
		return result, fmt.Errorf("%w: %v", ErrInvalidARCAResponse, err)
	}
	arcaResult := response.Result
	if len(arcaResult.Errors) > 0 {
		msg := arcaResult.Errors[0].Msg
		if strings.TrimSpace(msg) == "" {
			msg = "ARCA error"
		}
		return result, fmt.Errorf("%w: %s", ErrARCARejected, msg)
	}
	if arcaResult.PtoVta != identity.PosNumber || arcaResult.CbteTipo != identity.CbteType {
		return result, ErrInvalidARCAResponse
	}
	if arcaResult.CbteNro < 0 {
		return result, ErrInvalidARCAResponse
	}
	arcaNumber := arcaResult.CbteNro

	err = s.withinTx(ctx, func(tx pgx.Tx) error {
		var previous, reserved int64
		err := tx.QueryRow(ctx, `SELECT last_authorized, last_reserved
			FROM invoice_number_sequence
			WHERE issuer_cuit = $1 AND arca_environment = $2
			  AND pos_number = $3 AND cbte_type = $4
			FOR UPDATE`,
			identity.IssuerCUIT, string(identity.ARCAEnvironment),
			identity.PosNumber, identity.CbteType).Scan(&previous, &reserved)
		if errors.Is(err, pgx.ErrNoRows) {
			result.fill(arcaNumber, 0, 0, false, false)
			return issuance.ErrNumberSequenceNotInitialized
		}
		if err != nil {
			return fmt.Errorf("lock number sequence: %w", err)
		}
		result.fill(arcaNumber, previous, previous, false, false)

		if err := s.numbers.CheckAvailability(ctx, tx, identity); err != nil {
			return err
		}

		if arcaNumber > previous {
			sequence, err := s.numbers.Synchronize(ctx, tx, identity, arcaNumber)
			if err != nil {
				return err
			}
			result.fill(arcaNumber, previous, sequence.LastAuthorized, true, false)
		} else if arcaNumber == previous {
			result.fill(arcaNumber, previous, previous, false, false)
		} else {
			result.fill(arcaNumber, previous, previous, false, true)
			return ErrNumberingInconsistent
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNumberingInconsistent) {
			result.fill(arcaNumber, result.PreviousAuthorized, result.PreviousAuthorized, false, true)
		}
		return result, err
	}
	return result, nil
}

func (s *NumberSynchronizationService) withinTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func parseSyncArgs(args []any) (NumberSynchronizationRequest, error) {
	if len(args) == 0 {
		return NumberSynchronizationRequest{}, fmt.Errorf("number synchronization service: missing request")
	}
	if len(args) == 1 {
		switch value := args[0].(type) {
		case NumberSynchronizationRequest:
			return value, nil
		case issuance.NumberSequenceIdentity:
			return NumberSynchronizationRequest{Identity: value}, nil
		default:
			return NumberSynchronizationRequest{}, fmt.Errorf("number synchronization service: invalid request")
		}
	}
	if len(args) == 2 {
		identity, ok1 := args[0].(issuance.NumberSequenceIdentity)
		auth, ok2 := args[1].(soap.Auth)
		if ok1 && ok2 {
			return NumberSynchronizationRequest{Identity: identity, Auth: auth}, nil
		}
		req, ok := args[0].(NumberSynchronizationRequest)
		if ok {
			// allow second arg to override auth
			if auth, ok := args[1].(soap.Auth); ok {
				req.Auth = auth
				return req, nil
			}
		}
		return NumberSynchronizationRequest{}, fmt.Errorf("number synchronization service: invalid request")
	}
	// Positional: cuit, environment, pos, cbteType, auth
	if len(args) >= 5 {
		cuit, ok1 := args[0].(string)
		pos, ok3 := toInt(args[2])
		cbte, ok4 := toInt(args[3])
		auth, ok5 := args[4].(soap.Auth)
		if ok1 && ok3 && ok4 && ok5 {
			env, err := toEnvironment(args[1])
			if err != nil {
				return NumberSynchronizationRequest{}, err
			}
			return NumberSynchronizationRequest{
				IssuerCUIT:  cuit,
				Environment: env,
				PosNumber:   pos,
				CbteType:    cbte,
				Auth:        auth,
			}, nil
		}
	}
	return NumberSynchronizationRequest{}, fmt.Errorf("number synchronization service: invalid request")
}

func toInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

func validateNumberSequenceIdentity(id issuance.NumberSequenceIdentity) error {
	if len(id.IssuerCUIT) != 11 {
		return issuance.ErrValidation
	}
	for _, digit := range id.IssuerCUIT {
		if digit < '0' || digit > '9' {
			return issuance.ErrValidation
		}
	}
	if !id.ARCAEnvironment.Valid() {
		return issuance.ErrValidation
	}
	if id.PosNumber < 1 || id.PosNumber > 99998 {
		return issuance.ErrValidation
	}
	if id.CbteType <= 0 {
		return issuance.ErrValidation
	}
	return nil
}

func toEnvironment(value any) (wsaa.ARCAEnvironment, error) {
	switch v := value.(type) {
	case wsaa.ARCAEnvironment:
		return v, nil
	case string:
		env := wsaa.ARCAEnvironment(v)
		if !env.Valid() {
			return "", issuance.ErrValidation
		}
		return env, nil
	}
	return "", issuance.ErrValidation
}
