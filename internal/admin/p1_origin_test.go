package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestOriginExactHTTPSAllowed(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://example.com")
	if !validOrigin(r) {
		t.Fatal("valid HTTPS origin rejected")
	}
}

func TestOriginHTTPSAllowedHTTPReceivedRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "http://example.com")
	if validOrigin(r) {
		t.Fatal("HTTP origin accepted for HTTPS allowlist")
	}
}

func TestOriginHTTPAllowedHTTPSReceivedRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "http://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://example.com")
	if validOrigin(r) {
		t.Fatal("HTTPS origin accepted for HTTP allowlist")
	}
}

func TestOriginDifferentPortsRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com:8443")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://example.com")
	if validOrigin(r) {
		t.Fatal("default port accepted for explicit port allowlist")
	}
}

func TestOriginDefaultPortsNormalized(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com:443"
	r.Header.Set("Origin", "https://example.com:443")
	if !validOrigin(r) {
		t.Fatal("explicit default port rejected")
	}
}

func TestOriginRefererDifferentSchemeRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Referer", "http://example.com/page")
	if validOrigin(r) {
		t.Fatal("Referer with different scheme accepted")
	}
}

func TestOriginDifferentHostRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://evil.com")
	if validOrigin(r) {
		t.Fatal("different host accepted")
	}
}

func TestOriginMalformedRejected(t *testing.T) {
	t.Setenv("ADMIN_ALLOWED_ORIGINS", "https://example.com")
	r := httptest.NewRequest(http.MethodPost, "https://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "://bad")
	if validOrigin(r) {
		t.Fatal("malformed origin accepted")
	}
}

func TestOriginNoAllowlistComparesRequestScheme(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://example.com")
	if validOrigin(r) {
		t.Fatal("HTTPS origin accepted for HTTP request")
	}
}

func TestOriginTrustedProxyScheme(t *testing.T) {
	t.Setenv("ADMIN_TRUSTED_PROXIES", "10.0.0.1")
	r := httptest.NewRequest(http.MethodPost, "http://example.com/x", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Host = "example.com"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("Origin", "https://example.com")
	if !validOrigin(r) {
		t.Fatal("trusted proxy HTTPS origin rejected")
	}
	_ = os.Args
}
