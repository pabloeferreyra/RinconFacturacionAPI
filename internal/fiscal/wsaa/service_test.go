package wsaa

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa/soap"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}

type fakeTransport struct {
	mu      sync.Mutex
	calls   int
	cms     []string
	respond func(uniqueID uint32) ([]byte, error)
	delay   time.Duration
}

func (f *fakeTransport) Login(ctx context.Context, cmsBase64 string) ([]byte, error) {
	f.mu.Lock()
	f.calls++
	f.cms = append(f.cms, cmsBase64)
	respond := f.respond
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	uniqueID, err := traUniqueID(cmsBase64)
	if err != nil {
		return nil, err
	}
	if respond == nil {
		return nil, errors.New("fake transport has no responder")
	}
	return respond(uniqueID)
}

func (f *fakeTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func traUniqueID(cmsBase64 string) (uint32, error) {
	der, err := base64.StdEncoding.DecodeString(cmsBase64)
	if err != nil {
		return 0, err
	}
	parsed, err := pkcs7.Parse(der)
	if err != nil {
		return 0, err
	}
	var document struct {
		Header struct {
			UniqueID uint32 `xml:"uniqueId"`
		} `xml:"header"`
		Service string `xml:"service"`
	}
	if err := xml.Unmarshal(parsed.Content, &document); err != nil {
		return 0, err
	}
	if document.Service != serviceWSFE {
		return 0, errors.New("unexpected TRA service")
	}
	return document.Header.UniqueID, nil
}

func validResponder(clock *testClock, environment ARCAEnvironment, material *testMaterial) func(uint32) ([]byte, error) {
	return func(uniqueID uint32) ([]byte, error) {
		now := clock.Now()
		source, err := destinationFor(environment)
		if err != nil {
			return nil, err
		}
		return []byte(ticketXML(source, ticketDestination(material.certificate), uniqueID,
			now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")), nil
	}
}

type authorityCounter struct {
	mu     sync.Mutex
	calls  int
	failAt int
}

func (a *authorityCounter) callback(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.failAt > 0 && a.calls >= a.failAt {
		return errors.New("lease lost")
	}
	return nil
}

func (a *authorityCounter) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

func newTestService(t *testing.T, clock *testClock, transport Transport) *Service {
	t.Helper()
	service, err := New(Config{
		Now:               clock.Now,
		ClockSkew:         0,
		CacheSize:         8,
		CacheSafetyMargin: 5 * time.Minute,
		Clients: func(ARCAEnvironment) (Transport, error) {
			return transport, nil
		},
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return service
}

func newTestRequest(t *testing.T, material *testMaterial, environment ARCAEnvironment, authority func(context.Context) error) Request {
	t.Helper()
	return Request{
		TenantID:          testTenantID,
		CredentialID:      testCredentialID,
		IssuerCUIT:        testCUIT,
		ARCAEnvironment:   environment,
		CryptoEnvironment: testCryptoEnv,
		Material:          material.material,
		Reauthorize:       authority,
	}
}

func TestServiceFetchesAndReusesTicket(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	authority := &authorityCounter{}
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, authority.callback)

	first, err := service.Ticket(context.Background(), request)
	if err != nil {
		t.Fatalf("first ticket: %v", err)
	}
	if string(first.Token) != "token-value" || string(first.Sign) != "sign-value" {
		t.Fatalf("ticket = %q/%q", first.Token, first.Sign)
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls = %d; want 1", transport.count())
	}
	if authority.count() != 2 {
		t.Fatalf("authority checks = %d; want 2", authority.count())
	}

	second, err := service.Ticket(context.Background(), request)
	if err != nil {
		t.Fatalf("second ticket: %v", err)
	}
	if string(second.Token) != "token-value" {
		t.Fatal("cached token differs")
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls after reuse = %d; want 1", transport.count())
	}
	if authority.count() != 3 {
		t.Fatalf("authority checks after reuse = %d; want 3", authority.count())
	}
	if material.material.Certificate() == nil {
		t.Fatal("service destroyed the caller material")
	}
}

func TestServiceRenewsFiveMinutesBeforeExpiration(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)

	if _, err := service.Ticket(context.Background(), request); err != nil {
		t.Fatalf("first ticket: %v", err)
	}
	// The ticket expires nine hours after the request.
	clock.Advance(8*time.Hour + 54*time.Minute)
	if _, err := service.Ticket(context.Background(), request); err != nil {
		t.Fatalf("reuse ticket: %v", err)
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls with more than five minutes left = %d; want 1", transport.count())
	}
	clock.Advance(2 * time.Minute)
	if _, err := service.Ticket(context.Background(), request); err != nil {
		t.Fatalf("renewed ticket: %v", err)
	}
	if transport.count() != 2 {
		t.Fatalf("SOAP calls after renewal window = %d; want 2", transport.count())
	}
}

func TestServiceAlreadyAuthenticated(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: func(uint32) ([]byte, error) {
		return nil, &soap.Fault{Code: "coe.alreadyAuthenticated", Message: "valid ticket exists"}
	}}
	service := newTestService(t, clock, transport)
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)

	_, err := service.Ticket(context.Background(), request)
	if !errors.Is(err, ErrAlreadyAuthenticated) {
		t.Fatalf("error = %v; want ErrAlreadyAuthenticated", err)
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls = %d; want 1 (no retry)", transport.count())
	}
	if service.cache.len() != 0 {
		t.Fatal("coe.alreadyAuthenticated was cached as a ticket")
	}
}

func TestServiceOtherFaultIsNotMapped(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: func(uint32) ([]byte, error) {
		return nil, &soap.Fault{Code: "coe.notAuthorized", Message: "not authorized"}
	}}
	service := newTestService(t, clock, transport)
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)

	_, err := service.Ticket(context.Background(), request)
	var fault *soap.Fault
	if !errors.As(err, &fault) || fault.Code != "coe.notAuthorized" {
		t.Fatalf("error = %v; want coe.notAuthorized fault", err)
	}
	if errors.Is(err, ErrAlreadyAuthenticated) {
		t.Fatal("notAuthorized mapped to alreadyAuthenticated")
	}
}

func TestServiceDeduplicatesConcurrentRequests(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{
		respond: validResponder(clock, ARCAEnvironmentSandbox, material),
		delay:   100 * time.Millisecond,
	}
	service := newTestService(t, clock, transport)

	const callers = 8
	var wait sync.WaitGroup
	wait.Add(callers)
	results := make(chan Ticket, callers)
	failures := make(chan error, callers)
	for index := 0; index < callers; index++ {
		go func() {
			defer wait.Done()
			request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)
			ticket, err := service.Ticket(context.Background(), request)
			if err != nil {
				failures <- err
				return
			}
			results <- ticket
		}()
	}
	wait.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Fatalf("concurrent ticket: %v", err)
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls = %d; want 1", transport.count())
	}
	count := 0
	for ticket := range results {
		if len(ticket.Token) == 0 {
			t.Fatal("empty token")
		}
		count++
	}
	if count != callers {
		t.Fatalf("results = %d; want %d", count, callers)
	}
}

func TestServiceIsolation(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	first := defaultMaterial(t)
	// The same subject with a different key still needs a separate ticket.
	second := newTestMaterial(t, "srv-test", testCUIT)
	transport := &fakeTransport{respond: func(uniqueID uint32) ([]byte, error) {
		now := clock.Now()
		return []byte(ticketXML(traSandboxDestination, ticketDestination(first.certificate), uniqueID,
			now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")), nil
	}}
	service := newTestService(t, clock, transport)

	authority := (&authorityCounter{}).callback
	base := newTestRequest(t, first, ARCAEnvironmentSandbox, authority)
	if _, err := service.Ticket(context.Background(), base); err != nil {
		t.Fatalf("base ticket: %v", err)
	}

	otherTenant := base
	otherTenant.TenantID = "33333333-3333-4333-8333-333333333333"
	if _, err := service.Ticket(context.Background(), otherTenant); err != nil {
		t.Fatalf("tenant ticket: %v", err)
	}
	if transport.count() != 2 {
		t.Fatalf("SOAP calls after tenant change = %d; want 2", transport.count())
	}

	otherMaterial := base
	otherMaterial.Material = second.material
	if _, err := service.Ticket(context.Background(), otherMaterial); err != nil {
		t.Fatalf("certificate ticket: %v", err)
	}
	if transport.count() != 3 {
		t.Fatalf("SOAP calls after certificate change = %d; want 3", transport.count())
	}
}

func TestServiceSeparatesEnvironments(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	calls := 0
	transport := &fakeTransport{respond: func(uniqueID uint32) ([]byte, error) {
		calls++
		now := clock.Now()
		environment := ARCAEnvironmentSandbox
		if calls == 2 {
			environment = ARCAEnvironmentProduction
		}
		source, err := destinationFor(environment)
		if err != nil {
			return nil, err
		}
		return []byte(ticketXML(source, ticketDestination(material.certificate), uniqueID,
			now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")), nil
	}}
	service := newTestService(t, clock, transport)
	authority := (&authorityCounter{}).callback

	sandbox := newTestRequest(t, material, ARCAEnvironmentSandbox, authority)
	if _, err := service.Ticket(context.Background(), sandbox); err != nil {
		t.Fatalf("sandbox ticket: %v", err)
	}
	production := newTestRequest(t, material, ARCAEnvironmentProduction, authority)
	if _, err := service.Ticket(context.Background(), production); err != nil {
		t.Fatalf("production ticket: %v", err)
	}
	if transport.count() != 2 {
		t.Fatalf("SOAP calls = %d; want 2", transport.count())
	}
}

func TestServiceAuthorityFailureBeforeSigning(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	authority := &authorityCounter{failAt: 1}
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, authority.callback)

	ticket, err := service.Ticket(context.Background(), request)
	if !errors.Is(err, ErrAuthorityLost) {
		t.Fatalf("error = %v; want ErrAuthorityLost", err)
	}
	if transport.count() != 0 {
		t.Fatalf("SOAP calls = %d; want 0", transport.count())
	}
	if ticket.Token != nil {
		t.Fatal("ticket returned without authority")
	}
}

func TestServiceAuthorityFailureAfterFetch(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	authority := &authorityCounter{failAt: 2}
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, authority.callback)

	ticket, err := service.Ticket(context.Background(), request)
	if !errors.Is(err, ErrAuthorityLost) {
		t.Fatalf("error = %v; want ErrAuthorityLost", err)
	}
	if ticket.Token != nil {
		t.Fatal("ticket delivered after losing authority")
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls = %d; want 1", transport.count())
	}

	request.Reauthorize = (&authorityCounter{}).callback
	if _, err := service.Ticket(context.Background(), request); err != nil {
		t.Fatalf("ticket with authority: %v", err)
	}
	if transport.count() != 1 {
		t.Fatalf("SOAP calls after cached recovery = %d; want 1", transport.count())
	}
}

func TestServiceRespectsCancellation(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.Ticket(ctx, request); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v; want context.Canceled", err)
	}
	if transport.count() != 0 {
		t.Fatalf("SOAP calls = %d; want 0", transport.count())
	}
}

func TestServiceRejectsInvalidRequests(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: validResponder(clock, ARCAEnvironmentSandbox, material)}
	service := newTestService(t, clock, transport)
	authority := (&authorityCounter{}).callback
	base := newTestRequest(t, material, ARCAEnvironmentSandbox, authority)

	cases := map[string]func(*Request){
		"tenant":        func(r *Request) { r.TenantID = "not-a-uuid" },
		"credential":    func(r *Request) { r.CredentialID = "not-a-uuid" },
		"cuit":          func(r *Request) { r.IssuerCUIT = "123" },
		"environment":   func(r *Request) { r.ARCAEnvironment = ARCAEnvironment("homologacion") },
		"crypto":        func(r *Request) { r.CryptoEnvironment = "HOMOLOGACION" },
		"material":      func(r *Request) { r.Material = nil },
		"reauthorize":   func(r *Request) { r.Reauthorize = nil },
		"cuit mismatch": func(r *Request) { r.IssuerCUIT = "20999999999" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			request := base
			mutate(&request)
			if _, err := service.Ticket(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v; want ErrInvalidRequest", err)
			}
		})
	}
	if transport.count() != 0 {
		t.Fatalf("SOAP calls = %d; want 0", transport.count())
	}

	destroyed := defaultMaterial(t)
	destroyed.material.Destroy()
	request := newTestRequest(t, destroyed, ARCAEnvironmentSandbox, authority)
	if _, err := service.Ticket(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("destroyed material error = %v", err)
	}
}

func TestServiceUnknownOutcomeIsNotRejection(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	material := defaultMaterial(t)
	transport := &fakeTransport{respond: func(uint32) ([]byte, error) {
		return nil, errors.Join(soap.ErrOutcomeUnknown, context.DeadlineExceeded)
	}}
	service := newTestService(t, clock, transport)
	request := newTestRequest(t, material, ARCAEnvironmentSandbox, (&authorityCounter{}).callback)

	_, err := service.Ticket(context.Background(), request)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("error = %v; want ErrOutcomeUnknown", err)
	}
	if errors.Is(err, ErrAlreadyAuthenticated) {
		t.Fatal("unknown outcome interpreted as an ARCA rejection")
	}
}

func TestNewServiceRejectsInvalidConfig(t *testing.T) {
	valid := Config{Clients: func(ARCAEnvironment) (Transport, error) {
		return &fakeTransport{}, nil
	}}
	negativeSkew := valid
	negativeSkew.ClockSkew = -time.Minute
	negativeMargin := valid
	negativeMargin.CacheSafetyMargin = -time.Minute
	badFactory := Config{Clients: func(ARCAEnvironment) (Transport, error) {
		return nil, errors.New("no client")
	}}
	nilClient := Config{Clients: func(ARCAEnvironment) (Transport, error) {
		return nil, nil
	}}
	for name, config := range map[string]Config{
		"negative skew":   negativeSkew,
		"negative margin": negativeMargin,
		"factory error":   badFactory,
		"nil client":      nilClient,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(config); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v; want ErrInvalidRequest", err)
			}
		})
	}
}

func TestNewServiceUsesFixedEndpoints(t *testing.T) {
	service, err := New(Config{})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	for _, environment := range []ARCAEnvironment{
		ARCAEnvironmentSandbox,
		ARCAEnvironmentProduction,
	} {
		client, ok := service.clients[environment].(*soap.Client)
		if !ok || client == nil {
			t.Fatalf("%s client is not a SOAP client", environment)
		}
	}
	if endpoint, _ := endpointFor(ARCAEnvironmentSandbox); !strings.Contains(endpoint, "wsaahomo") {
		t.Fatalf("sandbox endpoint = %q", endpoint)
	}
}
