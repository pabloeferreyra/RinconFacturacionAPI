package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
	"net/url"
	"os"
	"strings"
)

type OperatorContext struct {
	Operator Operator
	Session  Session
}

type operatorContextKey struct{}

func OperatorFromContext(ctx context.Context) (OperatorContext, bool) {
	value, ok := ctx.Value(operatorContextKey{}).(OperatorContext)
	return value, ok
}

func (s *AuthService) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-rf_admin_session")
		if err != nil {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		op, sess, err := s.ValidateSession(r.Context(), cookie.Value)
		if err != nil {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if isUnsafeMethod(r.Method) {
			if !validCSRF(r, sess) {
				_ = s.LogAccessDenied(r.Context(), op.ID, "csrf", r)
				writeAdminError(w, http.StatusForbidden, "forbidden")
				return
			}
			if !validOrigin(r) {
				_ = s.LogAccessDenied(r.Context(), op.ID, "origin", r)
				writeAdminError(w, http.StatusForbidden, "forbidden")
				return
			}
		}
		ctx := context.WithValue(r.Context(), operatorContextKey{}, OperatorContext{Operator: op, Session: sess})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isUnsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func validCSRF(r *http.Request, sess Session) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		return false
	}
	sum := sha256Hash([]byte(token))
	return subtle.ConstantTimeCompare(sum, sess.CSRFTokenHash) == 1
}

func validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		if !originAllowed(u.Host, r.Host) {
			return false
		}
		return true
	}
	referer := r.Header.Get("Referer")
	if referer != "" {
		u, err := url.Parse(referer)
		if err != nil {
			return false
		}
		if !originAllowed(u.Host, r.Host) {
			return false
		}
		return true
	}
	// If no Origin/Referer, allow same-origin browserless clients.
	return true
}

func originAllowed(host, requestHost string) bool {
	allowed := os.Getenv("ADMIN_ALLOWED_ORIGINS")
	if allowed != "" {
		for _, item := range strings.Split(allowed, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			u, err := url.Parse(item)
			candidate := item
			if err == nil && u.Host != "" {
				candidate = u.Host
			}
			if strings.EqualFold(candidate, host) {
				return true
			}
		}
		return false
	}
	return strings.EqualFold(host, requestHost)
}

func (s *AuthService) LogAccessDenied(ctx context.Context, actorID, reason string, r *http.Request) error {
	now := s.nowUTC()
	return s.withinTx(ctx, func(tx pgx.Tx) error {
		return s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "operator_access_denied", OccurredAt: now, Result: "failure",
			ActorOperatorID: strPtrOrNil(actorID),
			ClientIP:        strPtr(clientIPFromRequest(r)), UserAgent: strPtr(r.UserAgent()),
			ReasonCode: strPtr(reason),
		})
	})
}

func clientIPFromRequest(r *http.Request) string {
	// Prefer direct remote address; proxy handling is deployment-specific.
	host, _, err := netSplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func netSplitHostPort(v string) (string, string, error) {
	// local helper to avoid import cycle naming
	for i := len(v) - 1; i >= 0; i-- {
		if v[i] == ':' {
			return v[:i], v[i+1:], nil
		}
	}
	return v, "", nil
}

func sha256Hash(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func writeAdminError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
