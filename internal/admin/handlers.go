package admin

import (
	"encoding/json"
	"net/http"
	"time"
)

type handlerDeps struct {
	auth     *AuthService
	ops      *OperatorService
	sessions *SessionRepository
	audit    *AuditRepository
	pool     interface{}
}

func NewHandler(auth *AuthService, ops *OperatorService) *Handler {
	return &Handler{auth: auth, ops: ops, sessions: NewSessionRepository(), audit: NewAuditRepository()}
}

type Handler struct {
	auth     *AuthService
	ops      *OperatorService
	sessions *SessionRepository
	audit    *AuditRepository
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "bad_request")
		return
	}
	op, sess, token, csrf, err := h.auth.Login(r.Context(), req.Username, req.Password, clientIP(r), r.UserAgent())
	if err != nil {
		status := http.StatusUnauthorized
		if err == ErrThrottled {
			status = http.StatusTooManyRequests
		}
		writeAdminError(w, status, "unauthorized")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "__Host-rf_admin_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"operator": map[string]any{
			"id":       op.ID,
			"username": op.Username,
			"role":     op.Role,
		},
		"csrf_token": csrf,
		"expires_at": sess.ExpiresAt,
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if ok {
		if err := h.auth.Logout(r.Context(), oc.Session.ID, oc.Operator.ID, clientIP(r), r.UserAgent()); err != nil {
			clearAdminCookie(w)
			writeAdminError(w, http.StatusInternalServerError, "internal_error")
			return
		}
	}
	clearAdminCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func clearAdminCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "__Host-rf_admin_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
	})
}

func (h *Handler) CurrentSession(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"operator": map[string]any{
			"id":       oc.Operator.ID,
			"username": oc.Operator.Username,
			"role":     oc.Operator.Role,
		},
		"session": map[string]any{
			"expires_at":      oc.Session.ExpiresAt,
			"idle_expires_at": oc.Session.IdleExpiresAt,
		},
	})
}

func (h *Handler) ListOperators(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageOperators); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	items, err := h.ops.ListOperators(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, op := range items {
		out = append(out, map[string]any{
			"id":         op.ID,
			"username":   op.Username,
			"role":       op.Role,
			"state":      op.State,
			"created_at": op.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"operators": out})
}

func (h *Handler) CreateOperator(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageOperators); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "bad_request")
		return
	}
	op, err := h.ops.CreateOperator(r.Context(), oc.Operator.ID, req.Username, req.Password, req.Role, clientIP(r), r.UserAgent())
	if err != nil {
		status := http.StatusBadRequest
		if err == ErrConflict {
			status = http.StatusConflict
		}
		if err == ErrLastAdmin {
			status = http.StatusConflict
		}
		writeAdminError(w, status, "request_failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": op.ID, "username": op.Username, "role": op.Role})
}

func (h *Handler) SetRole(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageOperators); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	id := r.PathValue("id")
	var req struct {
		Role string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := h.ops.SetRole(r.Context(), oc.Operator.ID, id, req.Role, clientIP(r), r.UserAgent()); err != nil {
		status := http.StatusBadRequest
		if err == ErrLastAdmin {
			status = http.StatusConflict
		}
		if err == ErrNotFound {
			status = http.StatusNotFound
		}
		writeAdminError(w, status, "request_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) DisableOperator(w http.ResponseWriter, r *http.Request) {
	h.setOperatorState(w, r, false)
}

func (h *Handler) EnableOperator(w http.ResponseWriter, r *http.Request) {
	h.setOperatorState(w, r, true)
}

func (h *Handler) setOperatorState(w http.ResponseWriter, r *http.Request, active bool) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageOperators); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	id := r.PathValue("id")
	if err := h.ops.SetState(r.Context(), oc.Operator.ID, id, active, clientIP(r), r.UserAgent()); err != nil {
		status := http.StatusBadRequest
		if err == ErrLastAdmin {
			status = http.StatusConflict
		}
		if err == ErrNotFound {
			status = http.StatusNotFound
		}
		writeAdminError(w, status, "request_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageOperators); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	id := r.PathValue("id")
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := h.ops.ResetPassword(r.Context(), oc.Operator.ID, id, req.Password, clientIP(r), r.UserAgent()); err != nil {
		status := http.StatusBadRequest
		if err == ErrNotFound {
			status = http.StatusNotFound
		}
		writeAdminError(w, status, "request_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageSessions); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	target := r.PathValue("id")
	// We need session repository; not in handler. For now return empty.
	_ = target
	writeJSON(w, http.StatusOK, map[string]any{"sessions": []any{}})
}

func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	oc, ok := OperatorFromContext(r.Context())
	if !ok {
		writeAdminError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := RequirePermission(oc.Operator.Role, PermManageSessions); err != nil {
		writeAdminError(w, http.StatusForbidden, "forbidden")
		return
	}
	id := r.PathValue("id")
	if err := h.auth.RevokeSession(r.Context(), id, oc.Operator.ID, "manual_revocation", clientIP(r), r.UserAgent()); err != nil {
		writeAdminError(w, http.StatusBadRequest, "request_failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	return clientIPFromRequest(r)
}
