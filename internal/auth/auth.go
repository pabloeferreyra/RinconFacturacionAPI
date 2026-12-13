package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
)

const (
	reasonMalformed           = "malformed"
	reasonKeyNotFound         = "key_not_found"
	reasonKeyInvalid          = "key_invalid"
	reasonKeyRevoked          = "key_revoked"
	reasonKeyExpired          = "key_expired"
	reasonApplicationDisabled = "application_disabled"
	reasonTenantDisabled      = "tenant_disabled"
)

type KeyRecord struct {
	ID               string
	ApplicationID    string
	TenantID         string
	Hash             []byte
	HashKeyVersion   int16
	State            string
	ExpiresAt        *time.Time
	ApplicationState string
	TenantState      string
}

type Store interface {
	Lookup(context.Context, string) (KeyRecord, error)
	RecordRejection(context.Context, KeyRecord, string, string) error
	TouchLastUsed(context.Context, string, time.Time) (bool, error)
}

type Authenticator struct {
	store     Store
	peppers   *pepper.Set
	logger    *slog.Logger
	touches   *lastUsedCache
	malformed *malformedCounter
	now       func() time.Time
}

type Identity struct {
	TenantID      string
	ApplicationID string
	APIKeyID      string
}

type identityKey struct{}

func New(store Store, peppers *pepper.Set, logger *slog.Logger) *Authenticator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Authenticator{
		store: store, peppers: peppers, logger: logger,
		touches: newLastUsedCache(10000), malformed: newMalformedCounter(logger, 100, time.Minute),
		now: time.Now,
	}
}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(identityKey{}).(Identity)
	return identity, ok
}

func ContextWithIdentity(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, identity)
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
			a.malformed.Record()
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		value := values[0]
		if strings.Count(value, " ") != 1 || len(value) <= len("Bearer ") {
			a.malformed.Record()
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		token := value[len("Bearer "):]
		identity, status, err := a.authenticate(r.Context(), token)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		if status != http.StatusOK {
			writeError(w, status, "unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), identityKey{}, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *Authenticator) authenticate(ctx context.Context, token string) (Identity, int, error) {
	parsed, err := parseToken(token)
	if err != nil {
		a.malformed.Record()
		return Identity{}, http.StatusUnauthorized, nil
	}
	defer clear(parsed.secret[:])

	record, err := a.store.Lookup(ctx, parsed.keyID)
	if errors.Is(err, errKeyNotFound) {
		a.audit(ctx, KeyRecord{ID: parsed.keyID}, reasonKeyNotFound)
		return Identity{}, http.StatusUnauthorized, nil
	}
	if err != nil {
		return Identity{}, 0, err
	}
	var pepperKey [32]byte
	ok := false
	if a.peppers != nil && record.HashKeyVersion > 0 {
		pepperKey, ok = a.peppers.Key(uint16(record.HashKeyVersion))
	}
	if !ok {
		if record.State != "active" {
			a.audit(ctx, record, reasonKeyRevoked)
			return Identity{}, http.StatusUnauthorized, nil
		}
		return Identity{}, 0, errors.New("pepper unavailable")
	}
	mac := hmac.New(sha256.New, pepperKey[:])
	_, _ = mac.Write([]byte(token))
	expected := mac.Sum(nil)
	clear(pepperKey[:])
	valid := len(record.Hash) == len(expected) && subtle.ConstantTimeCompare(record.Hash, expected) == 1
	clear(expected)
	if !valid {
		a.audit(ctx, record, reasonKeyInvalid)
		return Identity{}, http.StatusUnauthorized, nil
	}
	if record.State != "active" {
		a.audit(ctx, record, reasonKeyRevoked)
		return Identity{}, http.StatusUnauthorized, nil
	}
	now := a.now()
	switch {
	case record.ExpiresAt != nil && !now.Before(*record.ExpiresAt):
		a.audit(ctx, record, reasonKeyExpired)
		return Identity{}, http.StatusUnauthorized, nil
	case record.ApplicationState != "active":
		a.audit(ctx, record, reasonApplicationDisabled)
		return Identity{}, http.StatusUnauthorized, nil
	case record.TenantState != "active":
		a.audit(ctx, record, reasonTenantDisabled)
		return Identity{}, http.StatusUnauthorized, nil
	}
	if a.touches.ShouldUpdate(record.ID, now) {
		if updated, err := a.store.TouchLastUsed(ctx, record.ID, now); err == nil && updated {
			a.touches.Record(record.ID, now)
		}
	}
	return Identity{TenantID: record.TenantID, ApplicationID: record.ApplicationID, APIKeyID: record.ID}, http.StatusOK, nil
}

func (a *Authenticator) audit(ctx context.Context, record KeyRecord, reason string) {
	if err := a.store.RecordRejection(ctx, record, record.ID, reason); err != nil {
		a.logger.Error("API key rejection audit failed")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

var errKeyNotFound = errors.New("API key not found")
