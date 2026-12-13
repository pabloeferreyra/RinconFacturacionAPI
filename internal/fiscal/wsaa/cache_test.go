package wsaa

import (
	"testing"
	"time"
)

func testCacheKey(tenant, credential, cryptoEnvironment string, environment ARCAEnvironment, service string) cacheKey {
	key := cacheKey{
		TenantID:          tenant,
		CredentialID:      credential,
		ARCAEnvironment:   environment,
		CryptoEnvironment: cryptoEnvironment,
		Service:           service,
	}
	key.CertificateSHA256[0] = 1
	return key
}

func testTicket(expiration time.Time) Ticket {
	return Ticket{
		Token:          []byte("token"),
		Sign:           []byte("sign"),
		GenerationTime: expiration.Add(-9 * time.Hour),
		ExpirationTime: expiration,
		UniqueID:       1,
	}
}

func TestCacheReuseAndRenewalMargin(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cache := newTicketCache(4)
	key := testCacheKey(testTenantID, testCredentialID, testCryptoEnv, ARCAEnvironmentSandbox, serviceWSFE)
	cache.put(key, testTicket(now.Add(10*time.Minute)), now)

	if _, ok := cache.get(key, now.Add(4*time.Minute), 5*time.Minute); !ok {
		t.Fatal("ticket with 6 minutes left must be reusable")
	}
	if _, ok := cache.get(key, now.Add(5*time.Minute), 5*time.Minute); ok {
		t.Fatal("ticket must be renewed five minutes before expiration")
	}
	if cache.len() != 0 {
		t.Fatalf("entries = %d; want 0", cache.len())
	}
}

func TestCacheIsolation(t *testing.T) {
	now := time.Now()
	base := testCacheKey(testTenantID, testCredentialID, testCryptoEnv, ARCAEnvironmentSandbox, serviceWSFE)
	variants := map[string]cacheKey{
		"tenant":      testCacheKey("33333333-3333-4333-8333-333333333333", testCredentialID, testCryptoEnv, ARCAEnvironmentSandbox, serviceWSFE),
		"credential":  testCacheKey(testTenantID, "44444444-4444-4444-8444-444444444444", testCryptoEnv, ARCAEnvironmentSandbox, serviceWSFE),
		"environment": testCacheKey(testTenantID, testCredentialID, testCryptoEnv, ARCAEnvironmentProduction, serviceWSFE),
		"crypto":      testCacheKey(testTenantID, testCredentialID, "produccion", ARCAEnvironmentSandbox, serviceWSFE),
		"service":     testCacheKey(testTenantID, testCredentialID, testCryptoEnv, ARCAEnvironmentSandbox, "wsfev1"),
		"certificate": func() cacheKey {
			key := base
			key.CertificateSHA256[0] = 2
			return key
		}(),
	}
	cache := newTicketCache(16)
	cache.put(base, testTicket(now.Add(time.Hour)), now)
	if _, ok := cache.get(base, now, 0); !ok {
		t.Fatal("base ticket missing")
	}
	for name, key := range variants {
		if key.id() == base.id() {
			t.Fatalf("%s shares the cache identity", name)
		}
		if _, ok := cache.get(key, now, 0); ok {
			t.Fatalf("%s reused the base ticket", name)
		}
	}
}

func TestCacheLimitsAndPurges(t *testing.T) {
	now := time.Now()
	cache := newTicketCache(2)
	first := testCacheKey(testTenantID, testCredentialID, testCryptoEnv, ARCAEnvironmentSandbox, serviceWSFE)
	second := first
	second.CertificateSHA256[0] = 2
	third := first
	third.CertificateSHA256[0] = 3

	cache.put(first, testTicket(now.Add(2*time.Hour)), now)
	cache.put(second, testTicket(now.Add(time.Hour)), now)
	cache.put(third, testTicket(now.Add(3*time.Hour)), now)
	if cache.len() != 2 {
		t.Fatalf("entries = %d; want 2", cache.len())
	}
	if _, ok := cache.get(second, now, 0); ok {
		t.Fatal("entry with the earliest expiration was not evicted")
	}
	if _, ok := cache.get(first, now, 0); !ok {
		t.Fatal("first entry evicted")
	}
	if _, ok := cache.get(third, now, 0); !ok {
		t.Fatal("third entry evicted")
	}

	cache.purge(now.Add(4*time.Hour), 0)
	if cache.len() != 0 {
		t.Fatalf("expired entries remain: %d", cache.len())
	}
}
