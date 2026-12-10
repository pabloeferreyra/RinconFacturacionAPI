package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
)

const (
	testCompactID = "00112233445566778899aabbccddeeff"
	testKeyID     = "00112233-4455-6677-8899-aabbccddeeff"
	testPepper    = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

type requiredVersions []uint16

func (r requiredVersions) ActiveKeyVersions(_ context.Context) ([]uint16, error) {
	return []uint16(r), nil
}

type testStore struct {
	record      KeyRecord
	lookupErr   error
	auditErr    error
	lookupCalls int
	auditCalls  int
	auditReason string
	touchCalls  int
	touchErr    error
	touchNoRows bool
	mu          sync.Mutex
}

func (s *testStore) Lookup(_ context.Context, id string) (KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookupCalls++
	if s.lookupErr != nil {
		return KeyRecord{}, s.lookupErr
	}
	if s.record.ID == "" || (id != testCompactID && id != testKeyID) {
		return KeyRecord{}, errKeyNotFound
	}
	return s.record, nil
}

func (s *testStore) RecordRejection(_ context.Context, _ KeyRecord, _, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditCalls++
	s.auditReason = reason
	return s.auditErr
}

func (s *testStore) TouchLastUsed(_ context.Context, _ string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touchCalls++
	return !s.touchNoRows && s.touchErr == nil, s.touchErr
}

func testToken(secret []byte) string {
	return "rfk_" + testCompactID + "_" + base64.RawURLEncoding.EncodeToString(secret)
}

func testPepperSet(t *testing.T, version uint16) *pepper.Set {
	t.Helper()
	dir := t.TempDir()
	key, err := hex.DecodeString(testPepper)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rfk_pepper_v1"), []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := pepper.Load(context.Background(), pepper.Options{Dir: dir, ActiveVersion: version, Required: requiredVersions{1}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func testRecord(token string) KeyRecord {
	key, _ := hex.DecodeString(testPepper)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(token))
	return KeyRecord{
		ID: testKeyID, ApplicationID: "11111111-1111-4111-8111-111111111111",
		TenantID: "22222222-2222-4222-8222-222222222222", Hash: mac.Sum(nil),
		HashKeyVersion: 1, State: "active", ApplicationState: "active", TenantState: "active",
	}
}

func TestParseToken(t *testing.T) {
	secret := make([]byte, 32)
	valid := testToken(secret)
	tests := []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", valid, true},
		{"prefix", "RFK" + valid[3:], false},
		{"hyphenated id", "rfk_00112233-4455-6677-8899-aabbccddeeff_" + base64.RawURLEncoding.EncodeToString(secret), false},
		{"uppercase id", "rfk_A0112233445566778899aabbccddeeff_" + base64.RawURLEncoding.EncodeToString(secret), false},
		{"separator", "rfk_00112233445566778899aabbccddeeff-" + base64.RawURLEncoding.EncodeToString(secret), false},
		{"short token", valid[:len(valid)-1], false},
		{"padding", valid + "=", false},
		{"noncanonical base64 pad bits", valid[:len(valid)-1] + "B", false},
		{"standard base64 alphabet", "rfk_" + testCompactID + "_" + strings.Replace(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)), "_", "/", 1), false},
		{"extra field", valid + "_x", false},
		{"space", valid + " ", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseToken(tt.token)
			if (err == nil) != tt.ok {
				t.Fatalf("parseToken() error = %v, want valid=%v", err, tt.ok)
			}
			if err == nil && got.keyID != testCompactID {
				t.Errorf("key ID = %q", got.keyID)
			}
		})
	}
}

func TestAuthenticate(t *testing.T) {
	token := testToken(make([]byte, 32))
	tests := []struct {
		name       string
		record     KeyRecord
		pepper     bool
		lookupErr  error
		wrongHash  bool
		status     int
		wantErr    bool
		wantReason string
		wantAudit  int
		wantTouch  int
	}{
		{"valid", testRecord(token), true, nil, false, http.StatusOK, false, "", 0, 1},
		{"unknown key", KeyRecord{}, true, nil, false, http.StatusUnauthorized, false, reasonKeyNotFound, 1, 0},
		{"wrong HMAC", testRecord(token), true, nil, true, http.StatusUnauthorized, false, reasonKeyInvalid, 1, 0},
		{"revoked", func() KeyRecord { r := testRecord(token); r.State = "revoked"; return r }(), true, nil, false, http.StatusUnauthorized, false, reasonKeyRevoked, 1, 0},
		{"expired", func() KeyRecord {
			r := testRecord(token)
			past := time.Now().Add(-time.Second)
			r.ExpiresAt = &past
			return r
		}(), true, nil, false, http.StatusUnauthorized, false, reasonKeyExpired, 1, 0},
		{"application disabled", func() KeyRecord { r := testRecord(token); r.ApplicationState = "disabled"; return r }(), true, nil, false, http.StatusUnauthorized, false, reasonApplicationDisabled, 1, 0},
		{"tenant disabled", func() KeyRecord { r := testRecord(token); r.TenantState = "disabled"; return r }(), true, nil, false, http.StatusUnauthorized, false, reasonTenantDisabled, 1, 0},
		{"active without pepper", testRecord(token), false, nil, false, 0, true, "", 0, 0},
		{"revoked without pepper", func() KeyRecord { r := testRecord(token); r.State = "revoked"; return r }(), false, nil, false, http.StatusUnauthorized, false, reasonKeyRevoked, 1, 0},
		{"lookup infrastructure error", testRecord(token), true, errors.New("db down"), false, 0, true, "", 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &testStore{record: tt.record, lookupErr: tt.lookupErr}
			if tt.wrongHash && len(store.record.Hash) != 0 {
				store.record.Hash[0] ^= 0xff
			}
			var peppers *pepper.Set
			if tt.pepper {
				peppers = testPepperSet(t, 1)
			}
			authenticator := New(store, peppers, slog.New(slog.NewTextHandler(io.Discard, nil)))
			identity, status, err := authenticator.authenticate(context.Background(), token)
			if (err != nil) != tt.wantErr || status != tt.status {
				t.Fatalf("authenticate status=%d err=%v, want status=%d err=%v", status, err, tt.status, tt.wantErr)
			}
			if store.auditCalls != tt.wantAudit || store.auditReason != tt.wantReason {
				t.Errorf("audits=%d reason=%q, want %d %q", store.auditCalls, store.auditReason, tt.wantAudit, tt.wantReason)
			}
			if store.touchCalls != tt.wantTouch {
				t.Errorf("touch calls=%d, want %d", store.touchCalls, tt.wantTouch)
			}
			if status == http.StatusOK && (identity.APIKeyID != testKeyID || identity.TenantID != store.record.TenantID || identity.ApplicationID != store.record.ApplicationID) {
				t.Errorf("identity = %+v", identity)
			}
		})
	}
}

func TestAuditAndLastUsedFailuresDoNotRejectValidKey(t *testing.T) {
	token := testToken(make([]byte, 32))
	store := &testStore{record: testRecord(token), touchErr: errors.New("db unavailable")}
	authenticator := New(store, testPepperSet(t, 1), slog.New(slog.NewTextHandler(io.Discard, nil)))
	authenticator.now = func() time.Time { return time.Now().UTC() }
	if _, status, err := authenticator.authenticate(context.Background(), token); err != nil || status != http.StatusOK {
		t.Fatalf("last-used failure rejected key: status=%d error=%v", status, err)
	}

	badToken := testToken(bytes.Repeat([]byte{0xff}, 32))
	store = &testStore{record: testRecord(token), auditErr: errors.New("audit unavailable")}
	authenticator = New(store, testPepperSet(t, 1), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, status, err := authenticator.authenticate(context.Background(), badToken); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("audit failure changed rejection: status=%d error=%v", status, err)
	}
}

func TestLastUsedCacheRequiresUpdatedRow(t *testing.T) {
	token := testToken(make([]byte, 32))
	store := &testStore{record: testRecord(token), touchNoRows: true}
	authenticator := New(store, testPepperSet(t, 1), slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	authenticator.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if _, status, err := authenticator.authenticate(context.Background(), token); err != nil || status != http.StatusOK {
			t.Fatalf("authentication status=%d error=%v", status, err)
		}
	}
	if store.touchCalls != 2 || !authenticator.touches.ShouldUpdate(testKeyID, now) {
		t.Fatalf("zero-row update cached: calls=%d", store.touchCalls)
	}
	store.touchNoRows = false
	for i := 0; i < 2; i++ {
		if _, status, err := authenticator.authenticate(context.Background(), token); err != nil || status != http.StatusOK {
			t.Fatalf("authentication status=%d error=%v", status, err)
		}
	}
	if store.touchCalls != 3 || authenticator.touches.ShouldUpdate(testKeyID, now) {
		t.Fatalf("successful update not cached: calls=%d", store.touchCalls)
	}
}

func TestMiddlewareHeadersAndIdentity(t *testing.T) {
	token := testToken(make([]byte, 32))
	store := &testStore{record: testRecord(token)}
	authenticator := New(store, testPepperSet(t, 1), slog.New(slog.NewTextHandler(io.Discard, nil)))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := IdentityFromContext(r.Context())
		if !ok || identity.APIKeyID != testKeyID {
			t.Errorf("authenticated identity missing: %+v", identity)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authenticator.Middleware(next)
	for _, value := range []string{"Bearer " + token, "bearer " + token, "Bearer  " + token, "Bearer " + token + " ", "Basic " + token} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Authorization", value)
		handler.ServeHTTP(recorder, request)
		if value == "Bearer "+token {
			if recorder.Code != http.StatusNoContent {
				t.Errorf("valid header status=%d", recorder.Code)
			}
		} else if recorder.Code != http.StatusUnauthorized || recorder.Body.String() != "{\"error\":\"unauthorized\"}\n" {
			t.Errorf("bad header response=%d %q", recorder.Code, recorder.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Add("Authorization", "Bearer "+token)
	request.Header.Add("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("duplicate headers status=%d", recorder.Code)
	}
}

func TestMiddlewareInfrastructureErrorAndMalformedLogging(t *testing.T) {
	token := testToken(make([]byte, 32))
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	store := &testStore{record: testRecord(token), lookupErr: errors.New("sensitive database failure")}
	authenticator := New(store, testPepperSet(t, 1), logger)
	authenticator.malformed.threshold = 1
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+token+"malformed")
	authenticator.Middleware(http.NotFoundHandler()).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || store.lookupCalls != 0 {
		t.Fatalf("malformed token status=%d lookup calls=%d", recorder.Code, store.lookupCalls)
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), "Authorization") || !strings.Contains(logs.String(), "count=1") {
		t.Fatalf("malformed credential logging was not aggregated and sanitized: %s", logs.String())
	}

	authenticator = New(store, testPepperSet(t, 1), logger)
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	authenticator.Middleware(http.NotFoundHandler()).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusInternalServerError || recorder.Body.String() != "{\"error\":\"internal_error\"}\n" {
		t.Fatalf("infrastructure response=%d %q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "sensitive") {
		t.Fatal("infrastructure error leaked in response")
	}
}

func TestLastUsedCacheConcurrentAndBounded(t *testing.T) {
	cache := newLastUsedCache(16)
	now := time.Now()
	cache.Record("key", now)
	if cache.ShouldUpdate("key", now.Add(lastUsedThrottle-time.Nanosecond)) {
		t.Fatal("cache allowed update before throttle elapsed")
	}
	if !cache.ShouldUpdate("key", now.Add(lastUsedThrottle)) {
		t.Fatal("cache suppressed update at throttle boundary")
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprint(i)
			cache.Record(id, now)
			_ = cache.ShouldUpdate(id, now.Add(time.Second))
		}(i)
	}
	wg.Wait()
	cache.mu.Lock()
	size := len(cache.entries)
	cache.mu.Unlock()
	if size > 16 {
		t.Fatalf("cache entries=%d exceeds limit", size)
	}
}
