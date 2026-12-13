package admin

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

func RegisterReconciliationRoutes(mux *http.ServeMux, pool *pgxpool.Pool) {
	mux.HandleFunc("POST /admin/operations/{id}/reconciliation", func(w http.ResponseWriter, r *http.Request) {
		oc, ok := OperatorFromContext(r.Context())
		if !ok {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := RequirePermission(oc.Operator.Role, PermReconcileOperations); err != nil {
			writeAdminError(w, http.StatusForbidden, "forbidden")
			return
		}
		id := r.PathValue("id")
		repo := issuance.NewOperationRepository()
		reqRepo := issuance.NewReconciliationRequestRepository()
		now := time.Now().UTC()
		var requestID string
		err := withinTxPool(r.Context(), pool, func(tx pgx.Tx) error {
			op, err := repo.Get(r.Context(), tx, id)
			if err != nil {
				return err
			}
			if op.State != issuance.OperationUncertain {
				return issuance.ErrOperationNotProcessable
			}
			if _, err := reqRepo.GetActiveByOperation(r.Context(), tx, id); err == nil {
				return issuance.ErrIdempotencyConflict
			}
			newID, err := newAdminUUID()
			if err != nil {
				return err
			}
			requestID = newID
			req := issuance.ReconciliationRequest{
				ID:                    newID,
				OperationID:           id,
				RequestedByOperatorID: oc.Operator.ID,
				State:                 issuance.ReconciliationRequested,
				RequestedAt:           now,
			}
			if err := reqRepo.Create(r.Context(), tx, req); err != nil {
				return err
			}
			return NewAuditRepository().Insert(r.Context(), tx, AuditEvent{
				EventType: "reconciliation_requested", OccurredAt: now, Result: "success",
				ActorOperatorID: &oc.Operator.ID, TargetOperatorID: nil,
				ReasonCode: strPtr("reconciliation_requested"),
			})
		})
		if err != nil {
			if err == issuance.ErrOperationNotProcessable {
				writeAdminError(w, http.StatusConflict, "operation_not_uncertain")
				return
			}
			if err == issuance.ErrIdempotencyConflict {
				writeAdminError(w, http.StatusConflict, "reconciliation_already_active")
				return
			}
			if err == issuance.ErrOperationNotFound {
				writeAdminError(w, http.StatusNotFound, "not_found")
				return
			}
			writeAdminError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"reconciliation_request_id": requestID})
	})

	mux.HandleFunc("GET /admin/operations/{id}/reconciliation", func(w http.ResponseWriter, r *http.Request) {
		oc, ok := OperatorFromContext(r.Context())
		if !ok {
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := RequirePermission(oc.Operator.Role, PermRead); err != nil {
			writeAdminError(w, http.StatusForbidden, "forbidden")
			return
		}
		id := r.PathValue("id")
		reqRepo := issuance.NewReconciliationRequestRepository()
		var resp map[string]any
		err := withinTxPool(r.Context(), pool, func(tx pgx.Tx) error {
			req, err := reqRepo.GetActiveByOperation(r.Context(), tx, id)
			if err != nil {
				// try latest? For simplicity return not found
				return err
			}
			resp = map[string]any{
				"reconciliation_request_id": req.ID,
				"state":                     string(req.State),
				"result":                    req.Result,
				"error_code":                req.ErrorCode,
				"error_message":             req.ErrorMessage,
			}
			return nil
		})
		if err != nil {
			writeAdminError(w, http.StatusNotFound, "not_found")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

func withinTxPool(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
