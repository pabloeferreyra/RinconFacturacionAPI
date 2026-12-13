package wsaa

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa/cms"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa/soap"
)

const (
	defaultCacheMargin = 5 * time.Minute
	defaultClockSkew   = 5 * time.Minute
)

// Transport sends one CMS to WSAA and returns the LoginTicketResponse XML.
type Transport interface {
	Login(ctx context.Context, cmsBase64 string) ([]byte, error)
}

// ClientFactory builds the transport of one ARCA environment. Production code
// never supplies it: the service uses the fixed WSAA endpoints.
type ClientFactory func(environment ARCAEnvironment) (Transport, error)

// Config configures the WSAA service.
type Config struct {
	// Now is the clock. It must not be nil after New fills the default.
	Now func() time.Time
	// ClockSkew is the accepted clock difference for generationTime.
	ClockSkew time.Duration
	// CacheSize is the maximum number of tickets kept in memory.
	CacheSize int
	// CacheSafetyMargin renews a ticket before it expires.
	CacheSafetyMargin time.Duration
	// Clients is optional and reserved for tests with a simulated server.
	Clients ClientFactory
	// UniqueID is optional and reserved for deterministic tests.
	UniqueID func() (uint32, error)
}

// Request is one WSAA ticket request. The caller keeps ownership of Material
// and must destroy it after use. The service never destroys it.
type Request struct {
	TenantID          string
	CredentialID      string
	IssuerCUIT        string
	ARCAEnvironment   ARCAEnvironment
	CryptoEnvironment string
	Material          *credential.Material
	// Reauthorize checks and refreshes the execution authority. The service
	// calls it before signing and again before returning a ticket.
	Reauthorize func(context.Context) error
}

// Service obtains and caches WSAA access tickets. It does not use leases,
// transactions or the network configuration of the caller.
type Service struct {
	now         func() time.Time
	clockSkew   time.Duration
	margin      time.Duration
	cache       *ticketCache
	clients     map[ARCAEnvironment]Transport
	newUniqueID func() (uint32, error)
	group       singleflight.Group
}

// New validates the configuration and builds the fixed WSAA clients.
func New(config Config) (*Service, error) {
	now := config.Now
	if now == nil {
		now = time.Now
	}
	skew := config.ClockSkew
	if skew == 0 {
		skew = defaultClockSkew
	}
	if skew < 0 {
		return nil, fmt.Errorf("%w: negative clock skew", ErrInvalidRequest)
	}
	margin := config.CacheSafetyMargin
	if margin == 0 {
		margin = defaultCacheMargin
	}
	if margin < 0 {
		return nil, fmt.Errorf("%w: negative cache margin", ErrInvalidRequest)
	}
	uniqueID := config.UniqueID
	if uniqueID == nil {
		uniqueID = newUniqueID
	}

	clients := make(map[ARCAEnvironment]Transport, 2)
	for _, environment := range []ARCAEnvironment{
		ARCAEnvironmentSandbox,
		ARCAEnvironmentProduction,
	} {
		var client Transport
		var err error
		if config.Clients != nil {
			client, err = config.Clients(environment)
			if err != nil {
				return nil, fmt.Errorf("%w: build WSAA client", ErrInvalidRequest)
			}
			if client == nil {
				return nil, fmt.Errorf("%w: nil WSAA client", ErrInvalidRequest)
			}
		} else {
			endpoint, endpointErr := endpointFor(environment)
			if endpointErr != nil {
				return nil, endpointErr
			}
			client, err = soap.NewClient(soap.Config{Endpoint: endpoint})
			if err != nil {
				return nil, fmt.Errorf("%w: build WSAA client", ErrInvalidRequest)
			}
		}
		clients[environment] = client
	}

	return &Service{
		now:         now,
		clockSkew:   skew,
		margin:      margin,
		cache:       newTicketCache(config.CacheSize),
		clients:     clients,
		newUniqueID: uniqueID,
	}, nil
}

// Ticket returns a reusable ticket or obtains a new one. It never logs and
// never returns a ticket after losing execution authority.
func (s *Service) Ticket(ctx context.Context, request Request) (Ticket, error) {
	if s == nil {
		return Ticket{}, ErrInvalidRequest
	}
	if ctx == nil {
		return Ticket{}, fmt.Errorf("%w: nil context", ErrInvalidRequest)
	}
	if err := ctx.Err(); err != nil {
		return Ticket{}, err
	}
	if err := validateRequest(request); err != nil {
		return Ticket{}, err
	}
	certificate := request.Material.Certificate()
	if certificate == nil {
		return Ticket{}, fmt.Errorf("%w: material is closed", ErrInvalidRequest)
	}
	if expected, err := certificateCUIT(certificate); err != nil || expected != request.IssuerCUIT {
		return Ticket{}, fmt.Errorf("%w: issuer CUIT does not match the certificate", ErrInvalidRequest)
	}
	certificateFingerprint := sha256.Sum256(certificate.Raw)
	key := cacheKey{
		TenantID:          request.TenantID,
		CredentialID:      request.CredentialID,
		CertificateSHA256: certificateFingerprint,
		ARCAEnvironment:   request.ARCAEnvironment,
		CryptoEnvironment: request.CryptoEnvironment,
		Service:           serviceWSFE,
	}

	if ticket, ok := s.cache.get(key, s.now(), s.margin); ok {
		return s.deliver(ctx, request, ticket)
	}

	value, err, _ := s.group.Do(key.id(), func() (any, error) {
		if ticket, ok := s.cache.get(key, s.now(), s.margin); ok {
			return ticket, nil
		}
		ticket, err := s.fetch(ctx, request, certificate)
		if err != nil {
			return Ticket{}, err
		}
		s.cache.put(key, ticket, s.now())
		return ticket.clone(), nil
	})
	if err != nil {
		return Ticket{}, err
	}
	ticket, ok := value.(Ticket)
	if !ok {
		return Ticket{}, ErrTicketInvalid
	}
	return s.deliver(ctx, request, ticket.clone())
}

// deliver checks the authority again and returns a private copy.
func (s *Service) deliver(ctx context.Context, request Request, ticket Ticket) (Ticket, error) {
	if err := authorize(ctx, request); err != nil {
		ticket.Clear()
		return Ticket{}, err
	}
	if err := ctx.Err(); err != nil {
		ticket.Clear()
		return Ticket{}, err
	}
	return ticket.clone(), nil
}

func (s *Service) fetch(ctx context.Context, request Request, certificate *x509.Certificate) (Ticket, error) {
	now := s.now()
	requestedAt := now
	// Authority is checked before the TRA is signed.
	if err := authorize(ctx, request); err != nil {
		return Ticket{}, err
	}
	if err := ctx.Err(); err != nil {
		return Ticket{}, err
	}
	uniqueID, err := s.newUniqueID()
	if err != nil {
		return Ticket{}, err
	}
	signer, err := request.Material.Signer()
	if err != nil {
		return Ticket{}, fmt.Errorf("%w: material is closed", ErrInvalidRequest)
	}
	tra, err := BuildTRA(request.ARCAEnvironment, uniqueID, now)
	if err != nil {
		return Ticket{}, err
	}
	defer clearBytes(tra)
	signed, err := cms.Sign(tra, certificate, signer)
	if err != nil {
		return Ticket{}, fmt.Errorf("%w: sign CMS", ErrTicketInvalid)
	}
	defer clearBytes(signed)
	encoded := base64.StdEncoding.EncodeToString(signed)

	client := s.clients[request.ARCAEnvironment]
	if client == nil {
		return Ticket{}, ErrInvalidRequest
	}
	payload, err := client.Login(ctx, encoded)
	if err != nil {
		var fault *soap.Fault
		if errors.As(err, &fault) && fault.Code == "coe.alreadyAuthenticated" {
			return Ticket{}, fmt.Errorf("%w: %s", ErrAlreadyAuthenticated, fault.Code)
		}
		return Ticket{}, err
	}
	return ParseTicket(payload, ticketExpectation{
		UniqueID:        uniqueID,
		ARCAEnvironment: request.ARCAEnvironment,
		Certificate:     certificate,
		RequestedAt:     requestedAt,
		Now:             s.now(),
		ClockSkew:       s.clockSkew,
	})
}

func authorize(ctx context.Context, request Request) error {
	if err := request.Reauthorize(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrAuthorityLost, err)
	}
	return nil
}

func validateRequest(request Request) error {
	if _, err := keyring.ParseUUID(request.TenantID); err != nil {
		return fmt.Errorf("%w: tenant", ErrInvalidRequest)
	}
	if _, err := keyring.ParseUUID(request.CredentialID); err != nil {
		return fmt.Errorf("%w: credential", ErrInvalidRequest)
	}
	if _, ok := cuitDigits(request.IssuerCUIT); !ok {
		return fmt.Errorf("%w: issuer CUIT", ErrInvalidRequest)
	}
	if !request.ARCAEnvironment.Valid() {
		return fmt.Errorf("%w: ARCA environment", ErrInvalidRequest)
	}
	if err := keyring.ValidateEnvironment(request.CryptoEnvironment); err != nil {
		return fmt.Errorf("%w: crypto environment", ErrInvalidRequest)
	}
	if request.Material == nil {
		return fmt.Errorf("%w: material", ErrInvalidRequest)
	}
	if request.Reauthorize == nil {
		return fmt.Errorf("%w: reauthorize callback", ErrInvalidRequest)
	}
	return nil
}
