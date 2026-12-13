package soap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPayload = `<loginTicketResponse version="1.0"><header><source>cn=wsaahomo,o=afip,c=ar,serialNumber=CUIT 33693450239</source></header></loginTicketResponse>`

func escapeXML(t *testing.T, value string) string {
	t.Helper()
	var buffer bytes.Buffer
	if err := xml.EscapeText(&buffer, []byte(value)); err != nil {
		t.Fatalf("escape: %v", err)
	}
	return buffer.String()
}

func envelope(inner string) string {
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` + inner + `</soap:Body></soap:Envelope>`
}

func successEnvelope(t *testing.T, payload string) string {
	return envelope(`<loginCmsResponse xmlns="http://wsaa.view.sua.dvadac.desein.afip.gov"><loginCmsReturn>` + escapeXML(t, payload) + `</loginCmsReturn></loginCmsResponse>`)
}

func faultEnvelope(code, message string) string {
	return envelope(`<soap:Fault><faultcode>` + code + `</faultcode><faultstring>` + message + `</faultstring></soap:Fault>`)
}

func newTestClient(t *testing.T, server *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	config := Config{
		Endpoint:       server.URL,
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

func TestLoginSuccess(t *testing.T) {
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
		_, _ = w.Write([]byte(successEnvelope(t, testPayload)))
	}))
	defer server.Close()

	client := newTestClient(t, server, nil)
	response, err := client.Login(context.Background(), "Q0VSTA==")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if string(response) != testPayload {
		t.Fatalf("payload = %q", response)
	}
	mu.Lock()
	defer mu.Unlock()
	if method != http.MethodPost {
		t.Fatalf("method = %s", method)
	}
	if !strings.HasPrefix(contentType, "text/xml") {
		t.Fatalf("content type = %q", contentType)
	}
	if soapAction != "" {
		t.Fatalf("SOAPAction = %q; want empty", soapAction)
	}
	if !strings.Contains(body, "<tns:in0>Q0VSTA==</tns:in0>") {
		t.Fatalf("body = %s", body)
	}
	if !strings.Contains(body, "loginCms") {
		t.Fatalf("body = %s", body)
	}
}

func TestLoginReportsSOAPFaults(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(faultEnvelope("ns1:coe.notAuthorized", "coe.notAuthorized: not allowed")))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Login(context.Background(), "Q0VSTA==")
	var fault *Fault
	if !errors.As(err, &fault) {
		t.Fatalf("error = %v; want Fault", err)
	}
	if fault.Code != "coe.notAuthorized" {
		t.Fatalf("code = %q", fault.Code)
	}
	if !errors.Is(err, ErrFault) {
		t.Fatal("fault does not wrap ErrFault")
	}
}

func TestLoginExtractsFaultCodeFromMessage(t *testing.T) {
	cases := map[string]struct {
		code    string
		message string
		want    string
	}{
		"already authenticated": {code: "soap:Server", message: "coe.alreadyAuthenticated: valid ticket", want: "coe.alreadyAuthenticated"},
		"invalid cms":           {code: "soap:Server", message: "cms.sign.invalid: bad signature", want: "cms.sign.invalid"},
		"unavailable":           {code: "wsn.unavailable", message: "service unavailable", want: "wsn.unavailable"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(faultEnvelope(testCase.code, testCase.message)))
			}))
			defer server.Close()
			client := newTestClient(t, server, nil)
			_, err := client.Login(context.Background(), "Q0VSTA==")
			var fault *Fault
			if !errors.As(err, &fault) || fault.Code != testCase.want {
				t.Fatalf("error = %v; want code %q", err, testCase.want)
			}
		})
	}
}

func TestLoginHTTPFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer server.Close()
	client := newTestClient(t, server, nil)

	_, err := client.Login(context.Background(), "Q0VSTA==")
	if !errors.Is(err, ErrHTTPStatus) {
		t.Fatalf("error = %v; want ErrHTTPStatus", err)
	}
}

func TestLoginRejectsUntrustedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(successEnvelope(t, testPayload)))
	}))
	defer server.Close()
	client := newTestClient(t, server, func(config *Config) {
		config.HTTPClient = &http.Client{}
	})

	_, err := client.Login(context.Background(), "Q0VSTA==")
	if !errors.Is(err, ErrTLS) {
		t.Fatalf("error = %v; want ErrTLS", err)
	}
}

func TestLoginRejectsMalformedResponses(t *testing.T) {
	cases := map[string]string{
		"not soap":        `<notSoap/>`,
		"missing body":    `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"></soap:Envelope>`,
		"two bodies":      `<?xml version="1.0"?><soap:Envelope><soap:Body></soap:Body><soap:Body></soap:Body></soap:Envelope>`,
		"two returns":     envelope(`<loginCmsResponse><loginCmsReturn>a</loginCmsReturn><loginCmsReturn>b</loginCmsReturn></loginCmsResponse>`),
		"unknown element": envelope(`<otherResponse/>`),
		"empty return":    envelope(`<loginCmsResponse><loginCmsReturn> </loginCmsReturn></loginCmsResponse>`),
		"trailing data":   `<soap:Envelope><soap:Body><loginCmsResponse><loginCmsReturn>a</loginCmsReturn></loginCmsResponse></soap:Body></soap:Envelope><extra/>`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			client := newTestClient(t, server, nil)
			_, err := client.Login(context.Background(), "Q0VSTA==")
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("error = %v; want ErrMalformedResponse", err)
			}
		})
	}
}

func TestLoginRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 4096)))
	}))
	defer server.Close()
	client := newTestClient(t, server, func(config *Config) {
		config.MaxResponse = 1024
	})

	_, err := client.Login(context.Background(), "Q0VSTA==")
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("error = %v; want ErrResponseTooLarge", err)
	}
}

func TestLoginTimeoutAfterSendIsUnknown(t *testing.T) {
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

	_, err := client.Login(context.Background(), "Q0VSTA==")
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("error = %v; want ErrOutcomeUnknown", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want deadline exceeded", err)
	}
}

func TestLoginCancellation(t *testing.T) {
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
	_, err := client.Login(ctx, "Q0VSTA==")
	if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want unknown outcome with deadline", err)
	}
}

func TestLoginTruncatedResponse(t *testing.T) {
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

	_, err := client.Login(context.Background(), "Q0VSTA==")
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("error = %v; want ErrOutcomeUnknown", err)
	}
}

func TestNewClientValidation(t *testing.T) {
	for name, endpoint := range map[string]string{
		"http":     "http://example.com/ws",
		"empty":    "",
		"userinfo": "https://user:pass@example.com/ws",
		"no host":  "https:///ws",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewClient(Config{Endpoint: endpoint}); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v; want ErrInvalidConfig", err)
			}
		})
	}
	client, err := NewClient(Config{Endpoint: "https://wsaa.afip.gov.ar/ws/services/LoginCms"})
	if err != nil || client == nil {
		t.Fatalf("valid endpoint rejected: %v", err)
	}
}

func TestLoginRejectsEmptyCMS(t *testing.T) {
	client, err := NewClient(Config{Endpoint: "https://wsaa.afip.gov.ar/ws/services/LoginCms"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Login(context.Background(), "  "); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("error = %v; want ErrInvalidConfig", err)
	}
}
