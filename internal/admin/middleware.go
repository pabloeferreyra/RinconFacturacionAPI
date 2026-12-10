package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"

	"github.com/jackc/pgx/v5"
	"net/url"
	"os"
	"strconv"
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
			clearAdminCookie(w)
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		op, sess, err := s.ValidateSession(r.Context(), cookie.Value)
		if err != nil {
			clearAdminCookie(w)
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
	requestOrigin := requestOriginString(r)
	if requestOrigin == "" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		return originAllowed(origin, requestOrigin)
	}
	referer := r.Header.Get("Referer")
	if referer != "" {
		return originAllowed(referer, requestOrigin)
	}
	// State-changing requests must have a verifiable Origin or Referer.
	return false
}

func originAllowed(origin, requestOrigin string) bool {
	allowed := strings.TrimSpace(os.Getenv("ADMIN_ALLOWED_ORIGINS"))
	if allowed != "" {
		canonical, ok := canonicalOrigin(origin)
		if !ok {
			return false
		}
		for _, item := range strings.Split(allowed, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			allowedCanonical, ok := canonicalOrigin(item)
			if ok && allowedCanonical == canonical {
				return true
			}
		}
		return false
	}
	originCanonical, ok1 := canonicalOrigin(origin)
	requestCanonical, ok2 := canonicalOrigin(requestOrigin)
	return ok1 && ok2 && originCanonical == requestCanonical
}

func canonicalOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
	} else {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return scheme + "://" + host + ":" + port, true
}

func requestOriginString(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if remoteIPTrusted(r) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			scheme = "https"
		}
	}
	if r.Host == "" {
		return ""
	}
	return scheme + "://" + r.Host
}

func remoteIPTrusted(r *http.Request) bool {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = host
	}
	ip := net.ParseIP(remoteHost)
	if ip == nil {
		return false
	}
	return ipInNets(ip, trustedProxyNets())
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
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remoteHost); err == nil {
		remoteHost = host
	}
	remoteIP := net.ParseIP(remoteHost)
	if remoteIP == nil {
		return remoteHost
	}

	trusted := trustedProxyNets()
	if !ipInNets(remoteIP, trusted) {
		return remoteIP.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteIP.String()
	}
	var forwarded []net.IP
	for _, part := range strings.Split(xff, ",") {
		ip := net.ParseIP(strings.TrimSpace(part))
		if ip != nil {
			forwarded = append(forwarded, ip)
		}
	}
	if len(forwarded) == 0 {
		return remoteIP.String()
	}
	// Select the rightmost forwarded IP that is not a trusted proxy.
	for i := len(forwarded) - 1; i >= 0; i-- {
		if !ipInNets(forwarded[i], trusted) {
			return forwarded[i].String()
		}
	}
	return forwarded[0].String()
}

func trustedProxyNets() []*net.IPNet {
	var nets []*net.IPNet
	for _, item := range strings.Split(os.Getenv("ADMIN_TRUSTED_PROXIES"), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(item); err == nil {
			nets = append(nets, ipnet)
			continue
		}
		if ip := net.ParseIP(item); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return nets
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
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
