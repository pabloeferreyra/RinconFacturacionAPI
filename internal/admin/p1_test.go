package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestValidOriginMissingRejected(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	if validOrigin(r) {
		t.Fatal("missing origin/referer was accepted")
	}
}

func TestValidOriginValid(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "http://example.com")
	if !validOrigin(r) {
		t.Fatal("valid origin rejected")
	}
}

func TestValidOriginInvalid(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "http://evil.com")
	if validOrigin(r) {
		t.Fatal("invalid origin accepted")
	}
}

func TestValidRefererValid(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Referer", "http://example.com/page")
	if !validOrigin(r) {
		t.Fatal("valid referer rejected")
	}
}

func TestValidRefererInvalid(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Referer", "http://evil.com/page")
	if validOrigin(r) {
		t.Fatal("invalid referer accepted")
	}
}

func TestClientIPDirect(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	if got := clientIPFromRequest(r); got != "192.0.2.10" {
		t.Fatalf("got %s", got)
	}
}

func TestClientIPTrustedProxyIPv4(t *testing.T) {
	t.Setenv("ADMIN_TRUSTED_PROXIES", "10.0.0.1")
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
	if got := clientIPFromRequest(r); got != "203.0.113.5" {
		t.Fatalf("got %s", got)
	}
}

func TestClientIPUntrustedProxyIgnoresHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "198.51.100.7:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.5")
	if got := clientIPFromRequest(r); got != "198.51.100.7" {
		t.Fatalf("got %s", got)
	}
}

func TestClientIPTrustedProxyIPv6(t *testing.T) {
	t.Setenv("ADMIN_TRUSTED_PROXIES", "2001:db8::1")
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "[2001:db8::1]:1234"
	r.Header.Set("X-Forwarded-For", "2001:db8::99")
	if got := clientIPFromRequest(r); got != "2001:db8::99" {
		t.Fatalf("got %s", got)
	}
}

func TestClientIPChainSelectsRightmostUntrusted(t *testing.T) {
	t.Setenv("ADMIN_TRUSTED_PROXIES", "10.0.0.1,10.0.0.2")
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "10.0.0.2:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.3, 10.0.0.1, 10.0.0.2")
	if got := clientIPFromRequest(r); got != "198.51.100.3" {
		t.Fatalf("got %s", got)
	}
}

func TestClientIPSpoofedHeaderFromUntrustedIgnored(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	_ = os.Args
	if got := clientIPFromRequest(r); got != "203.0.113.9" {
		t.Fatalf("got %s", got)
	}
}
