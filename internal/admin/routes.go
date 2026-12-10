package admin

import "net/http"

func RegisterRoutes(mux *http.ServeMux, h *Handler) {
	mux.HandleFunc("POST /admin/sessions", h.Login)
	mux.HandleFunc("DELETE /admin/sessions/current", h.Logout)
	mux.HandleFunc("GET /admin/sessions/current", h.CurrentSession)
	mux.HandleFunc("POST /admin/sessions/{id}/revoke", h.RevokeSession)

	mux.HandleFunc("GET /admin/operators", h.ListOperators)
	mux.HandleFunc("POST /admin/operators", h.CreateOperator)
	mux.HandleFunc("PATCH /admin/operators/{id}/role", h.SetRole)
	mux.HandleFunc("POST /admin/operators/{id}/disable", h.DisableOperator)
	mux.HandleFunc("POST /admin/operators/{id}/enable", h.EnableOperator)
	mux.HandleFunc("POST /admin/operators/{id}/reset-password", h.ResetPassword)
	mux.HandleFunc("GET /admin/operators/{id}/sessions", func(w http.ResponseWriter, r *http.Request) {
		oc, ok := OperatorFromContext(r.Context())
		if !ok {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := RequirePermission(oc.Operator.Role, PermManageSessions); err != nil {
			writeAdminError(w, http.StatusForbidden, "forbidden")
			return
		}
		items, err := h.auth.ListSessions(r.Context(), r.PathValue("id"))
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		out := make([]map[string]any, 0, len(items))
		for _, s := range items {
			out = append(out, map[string]any{
				"id":         s.ID,
				"created_at": s.CreatedAt,
				"expires_at": s.ExpiresAt,
				"revoked_at": s.RevokedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	})

	mux.HandleFunc("GET /admin/audit-events", func(w http.ResponseWriter, r *http.Request) {
		oc, ok := OperatorFromContext(r.Context())
		if !ok {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := RequirePermission(oc.Operator.Role, PermReadSecurityAudit); err != nil {
			writeAdminError(w, http.StatusForbidden, "forbidden")
			return
		}
		items, err := h.auth.ListAuditEvents(r.Context(), 100)
		if err != nil {
			writeAdminError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": items})
	})
}
