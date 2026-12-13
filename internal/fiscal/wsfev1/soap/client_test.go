package soap

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	"time"
)

const testToken = "token-value"
const testSign = "sign-value"
const testCuit = "33693450239"

func testAuth() Auth {
	return Auth{Token: testToken, Sign: testSign, Cuit: testCuit}
}

func responseEnvelope(t *testing.T, operation, inner string) string {
	t.Helper()
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/"><soap:Body><ar:` + operation + `Response>` + inner + `</ar:` + operation + `Response></soap:Body></soap:Envelope>`
}

func faultEnvelope(code, message, detail string) string {
	detailXML := ""
	if detail != "" {
		detailXML = `<detail>` + detail + `</detail>`
	}
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>` + code + `</faultcode><faultstring>` + message + `</faultstring>` + detailXML + `</soap:Fault></soap:Body></soap:Envelope>`
}

func newTestClient(t *testing.T, server *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	config := Config{
		Endpoints: map[wsaa.ARCAEnvironment]string{
			wsaa.ARCAEnvironmentSandbox: server.URL,
		},
		HTTPClient:     server.Client(),
		TotalTimeout:   2 * time.Second,
		ConnectTimeout: time.Second,
	}
	if mutate != nil {
		mutate(&config)
	}
	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return client
}

func TestCallBuildsEnvelopeAndAuth(t *testing.T) {
	var mu sync.Mutex
	var method, contentType, soapAction, body string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := io.ReadAll(r.Body)
		mu.Lock()
		method = r.Method
		contentType = r.Header.Get("Content-Type")
		soapAction = r.Header.Get("SOAPAction")
		body = string(payload)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(responseEnvelope(t, "FEDummy", `<AppServer>OK</AppServer>`)))
	}))
	defer server.Close()

	client := newTestClient(t, server, nil)
	response, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(string(response), "<AppServer>OK</AppServer>") {
		t.Fatalf("response = %s", response)
	}
	mu.Lock()
	defer mu.Unlock()
	if method != http.MethodPost {
		t.Fatalf("method = %s", method)
	}
	if !strings.HasPrefix(contentType, "text/xml") {
		t.Fatalf("content type = %q", contentType)
	}
	if soapAction != bizNamespace+"FEDummy" {
		t.Fatalf("SOAPAction = %q", soapAction)
	}
	for _, expected := range []string{
		`<soap:Envelope`,
		`xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"`,
		`xmlns:ar="http://ar.gov.afip.dif.FEV1/"`,
		`<ar:FEDummy>`,
		`<ar:Auth>`,
		`<ar:Token>token-value</ar:Token>`,
		`<ar:Sign>sign-value</ar:Sign>`,
		`<ar:Cuit>33693450239</ar:Cuit>`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("body missing %q: %s", expected, body)
		}
	}
}

func TestCallEmbedsParameters(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(responseEnvelope(t, "FECAESolicitar", `<Resultado>A</Resultado>`)))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)
	params := []byte(`<ar:FeCAEReq><ar:FeCabReq><ar:CantReg>1</ar:CantReg></ar:FeCabReq></ar:FeCAEReq>`)
	response, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FECAESolicitar", params, testAuth())
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(string(response), "<Resultado>A</Resultado>") {
		t.Fatalf("response = %s", response)
	}
}

func TestCallParsesFaultOn500(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(faultEnvelope("soap:Server", "coe.notAuthorized: not allowed", "<code>1000</code>")))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	var fault *Fault
	if !errors.As(err, &fault) {
		t.Fatalf("error = %v; want Fault", err)
	}
	if fault.Code != "coe.notAuthorized" {
		t.Fatalf("code = %q", fault.Code)
	}
	if !strings.Contains(fault.Detail, "1000") {
		t.Fatalf("detail = %q", fault.Detail)
	}
	if !errors.Is(err, ErrFault) {
		t.Fatal("fault does not wrap ErrFault")
	}
}

func TestCallParsesFaultOnOtherStatus(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(faultEnvelope("soap:Server", "coe.notAuthorized: not allowed", "")))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	var fault *Fault
	if !errors.As(err, &fault) {
		t.Fatalf("error = %v; want Fault", err)
	}
}

func TestCallHTTPFailureWithoutFault(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrHTTPStatus) {
		t.Fatalf("error = %v; want ErrHTTPStatus", err)
	}
}

func TestCallRejectsUntrustedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(responseEnvelope(t, "FEDummy", "")))
	}))
	defer server.Close()
	client := newTestClient(t, server, func(config *Config) {
		config.HTTPClient = &http.Client{}
	})

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrTLS) {
		t.Fatalf("error = %v; want ErrTLS", err)
	}
}

func TestCallRejectsMalformedResponse(t *testing.T) {
	cases := map[string]string{
		"not xml":    `<notSoap/>`,
		"no body":    `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"></soap:Envelope>`,
		"two bodies": `<?xml version="1.0"?><soap:Envelope><soap:Body></soap:Body><soap:Body></soap:Body></soap:Envelope>`,
		"trailing":   `<?xml version="1.0"?><soap:Envelope><soap:Body><ar:X xmlns:ar="http://ar.gov.afip.dif.FEV1/"/></soap:Body></soap:Envelope><extra/>`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			client := newTestClient(t, server, nil)
			_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("error = %v; want ErrMalformedResponse", err)
			}
		})
	}
}

func TestCallRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
	}))
	defer server.Close()
	client := newTestClient(t, server, func(config *Config) {
		config.MaxResponse = 1024
	})

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("error = %v; want ErrResponseTooLarge", err)
	}
}

func TestCallTimeoutAfterSendIsUnknown(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, func(config *Config) {
		config.TotalTimeout = 100 * time.Millisecond
	})

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want unknown outcome with deadline", err)
	}
}

func TestCallCancellation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := client.Call(ctx, wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want unknown outcome with deadline", err)
	}
}

func TestCallTruncatedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<soap:Envelope>"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("error = %v; want ErrOutcomeUnknown", err)
	}
}

func TestCallUnsupportedEnvironment(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err = client.Call(context.Background(), wsaa.ARCAEnvironment("homologacion"), "FEDummy", nil, testAuth())
	if !errors.Is(err, ErrUnsupportedEnvironment) {
		t.Fatalf("error = %v; want ErrUnsupportedEnvironment", err)
	}
}

func TestCallInvalidOperation(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err = client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "123bad", nil, testAuth())
	if !errors.Is(err, ErrInvalidOperation) {
		t.Fatalf("error = %v; want ErrInvalidOperation", err)
	}
	_, err = client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "", nil, testAuth())
	if !errors.Is(err, ErrInvalidOperation) {
		t.Fatalf("error = %v; want ErrInvalidOperation", err)
	}
}

func TestCallInvalidAuth(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, Auth{}); !errors.Is(err, ErrInvalidAuth) {
		t.Fatalf("error = %v; want ErrInvalidAuth", err)
	}
	if _, err := client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, Auth{Token: "t", Sign: "s", Cuit: "123"}); !errors.Is(err, ErrInvalidAuth) {
		t.Fatalf("error = %v; want ErrInvalidAuth", err)
	}
}

func TestCallInvalidParameters(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err = client.Call(context.Background(), wsaa.ARCAEnvironmentSandbox, "FEDummy", []byte(`<broken`), testAuth())
	if !errors.Is(err, ErrSerialization) {
		t.Fatalf("error = %v; want ErrSerialization", err)
	}
}

func TestCallRejectsEmptyContext(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err = client.Call(nil, wsaa.ARCAEnvironmentSandbox, "FEDummy", nil, testAuth())
	if err == nil {
		t.Fatal("nil context accepted")
	}
}

func TestNewClientValidation(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil || client == nil {
		t.Fatalf("new client: %v", err)
	}
	// Production endpoint is fixed.
	if _, err := client.endpointFor(wsaa.ARCAEnvironmentProduction); err != nil {
		t.Fatalf("production endpoint: %v", err)
	}
}

func TestFixedEndpoints(t *testing.T) {
	client, _ := NewClient(Config{})
	sandbox, _ := client.endpointFor(wsaa.ARCAEnvironmentSandbox)
	production, _ := client.endpointFor(wsaa.ARCAEnvironmentProduction)
	if sandbox != "https://wswhomo.afip.gov.ar/wsfev1/service.asmx" {
		t.Fatalf("sandbox = %q", sandbox)
	}
	if production != "https://servicios1.afip.gov.ar/wsfev1/service.asmx" {
		t.Fatalf("production = %q", production)
	}
}

// Ensure unused imports do not break compilation.
var _ = xml.Name{}
