package http

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/auth"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

type createOperationRequest struct {
	FiscalCredentialID     string            `json:"fiscal_credential_id"`
	ARCAEnvironment        string            `json:"arca_environment"`
	CbteType               int               `json:"cbte_type"`
	PosNumber              int               `json:"pos_number"`
	IssueDate              string            `json:"issue_date"`
	Concepto               int               `json:"concepto"`
	DocTipo                int               `json:"doc_tipo"`
	DocNro                 int64             `json:"doc_nro"`
	ImpTotal               string            `json:"imp_total"`
	ImpTotConc             string            `json:"imp_tot_conc"`
	ImpNeto                string            `json:"imp_neto"`
	ImpOpEx                string            `json:"imp_op_ex"`
	ImpIVA                 string            `json:"imp_iva"`
	ImpTrib                string            `json:"imp_trib"`
	MonId                  string            `json:"mon_id"`
	MonCotiz               string            `json:"mon_cotiz"`
	CondicionIVAReceptorId int               `json:"condicion_iva_receptor_id"`
	Iva                    []alicIvaRequest  `json:"iva"`
	Tributos               []tributoRequest  `json:"tributos"`
	CbtesAsoc              []cbteAsocRequest `json:"cbtes_asoc"`
	Opcionales             []opcionalRequest `json:"opcionales"`
	FchServDesde           *string           `json:"fch_serv_desde"`
	FchServHasta           *string           `json:"fch_serv_hasta"`
	FchVtoPago             *string           `json:"fch_vto_pago"`
	PeriodoAsoc            *periodoAsocReq   `json:"periodo_asoc"`
}

type alicIvaRequest struct {
	Id      int    `json:"id"`
	BaseImp string `json:"base_imp"`
	Importe string `json:"importe"`
}

type tributoRequest struct {
	Id      int    `json:"id"`
	Desc    string `json:"desc"`
	BaseImp string `json:"base_imp"`
	Alic    string `json:"alic"`
	Importe string `json:"importe"`
}

type cbteAsocRequest struct {
	Tipo    int     `json:"tipo"`
	PtoVta  int     `json:"pto_vta"`
	Nro     int64   `json:"nro"`
	Cuit    *int64  `json:"cuit"`
	CbteFch *string `json:"cbte_fch"`
}

type opcionalRequest struct {
	Id    string `json:"id"`
	Valor string `json:"valor"`
}

type periodoAsocReq struct {
	FchDesde string `json:"fch_desde"`
	FchHasta string `json:"fch_hasta"`
}

type OperationHandler struct {
	pool   *pgxpool.Pool
	create *issuance.CreateOperationService
}

func NewOperationHandler(pool *pgxpool.Pool, create *issuance.CreateOperationService) *OperationHandler {
	return &OperationHandler{pool: pool, create: create}
}

var (
	amountPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})\.[0-9]{2}$`)
	datePattern   = regexp.MustCompile(`^[0-9]{8}$`)
)

func (h *OperationHandler) CreateOperation(w http.ResponseWriter, r *http.Request) {
	identity, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if err := issuance.ValidateIdempotencyKey(idempotencyKey); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req createOperationRequest
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}

	if err := issuance.ValidateARCAEnvironment(issuance.ARCAEnvironment(req.ARCAEnvironment)); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.CbteType <= 0 || req.PosNumber <= 0 {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !datePattern.MatchString(req.IssueDate) {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	issueDate, err := time.Parse("20060102", req.IssueDate)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	for _, v := range []string{req.ImpTotal, req.ImpTotConc, req.ImpNeto, req.ImpOpEx, req.ImpIVA, req.ImpTrib, req.MonCotiz} {
		if v != "" && !amountPattern.MatchString(v) {
			// MonCotiz may be "1" not amount; skip strict for cotiz
		}
	}
	if !amountPattern.MatchString(req.ImpTotal) || !amountPattern.MatchString(req.ImpTotConc) ||
		!amountPattern.MatchString(req.ImpNeto) || !amountPattern.MatchString(req.ImpOpEx) ||
		!amountPattern.MatchString(req.ImpIVA) || !amountPattern.MatchString(req.ImpTrib) {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.MonId == "" || req.DocTipo <= 0 {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if req.FiscalCredentialID == "" {
		writeJSONError(w, http.StatusBadRequest, "bad_request")
		return
	}

	// fetch issuer CUIT from trusted source
	var issuerCUIT string
	if err := h.pool.QueryRow(r.Context(), `SELECT cuit FROM tenant WHERE id = $1::uuid`, identity.TenantID).Scan(&issuerCUIT); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// canonical payload for hash
	canonical := map[string]any{
		"fiscal_credential_id":      req.FiscalCredentialID,
		"arca_environment":          req.ARCAEnvironment,
		"cbte_type":                 req.CbteType,
		"pos_number":                req.PosNumber,
		"issue_date":                req.IssueDate,
		"concepto":                  req.Concepto,
		"doc_tipo":                  req.DocTipo,
		"doc_nro":                   req.DocNro,
		"imp_total":                 req.ImpTotal,
		"imp_tot_conc":              req.ImpTotConc,
		"imp_neto":                  req.ImpNeto,
		"imp_op_ex":                 req.ImpOpEx,
		"imp_iva":                   req.ImpIVA,
		"imp_trib":                  req.ImpTrib,
		"mon_id":                    req.MonId,
		"mon_cotiz":                 req.MonCotiz,
		"condicion_iva_receptor_id": req.CondicionIVAReceptorId,
		"iva":                       req.Iva,
		"tributos":                  req.Tributos,
		"cbtes_asoc":                req.CbtesAsoc,
		"opcionales":                req.Opcionales,
		"fch_serv_desde":            req.FchServDesde,
		"fch_serv_hasta":            req.FchServHasta,
		"fch_vto_pago":              req.FchVtoPago,
		"periodo_asoc":              req.PeriodoAsoc,
	}
	hash, err := issuance.CanonicalRequestHash(canonical)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	payloadBytes, err := json.Marshal(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	cmd := issuance.CreateOperationCommand{
		TenantID:           identity.TenantID,
		ApplicationID:      identity.ApplicationID,
		FiscalCredentialID: req.FiscalCredentialID,
		ARCAEnvironment:    issuance.ARCAEnvironment(req.ARCAEnvironment),
		IssuerCUIT:         issuerCUIT,
		IdempotencyKey:     idempotencyKey,
		RequestHash:        hash,
		RequestPayload:     payloadBytes,
		CbteType:           req.CbteType,
		PosNumber:          req.PosNumber,
		IssueDate:          issueDate,
	}

	op, err := h.create.CreateOperation(r.Context(), cmd)
	if err != nil {
		slog.WarnContext(r.Context(), "operation creation failed", "request_id", RequestIDFromContext(r.Context()), "tenant_id", identity.TenantID, "error", err.Error())
		if errors.Is(err, issuance.ErrIdempotencyConflict) {
			writeJSONError(w, http.StatusConflict, "idempotency_conflict")
			return
		}
		if errors.Is(err, issuance.ErrInvalidFiscalCredential) || errors.Is(err, issuance.ErrValidation) {
			writeJSONError(w, http.StatusBadRequest, "bad_request")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	slog.InfoContext(r.Context(), "operation created", "request_id", RequestIDFromContext(r.Context()), "operation_id", op.ID, "tenant_id", identity.TenantID, "state", string(op.State))
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        string(op.State),
	})
}

func (h *OperationHandler) GetOperation(w http.ResponseWriter, r *http.Request) {
	identity, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := r.PathValue("id")

	tx, err := h.pool.Begin(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	op, err := issuance.NewOperationRepository().GetForScope(r.Context(), tx, identity.TenantID, identity.ApplicationID, id)
	if err != nil {
		if errors.Is(err, issuance.ErrOperationNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	resp := map[string]any{
		"operation_id": op.ID,
		"state":        string(op.State),
	}

	switch op.State {
	case issuance.OperationPending, issuance.OperationProcessing:
		resp["cbte_type"] = op.CbteType
		resp["pos_number"] = op.PosNumber
		resp["issue_date"] = op.IssueDate.Format("20060102")
		resp["created_at"] = op.CreatedAt.UTC().Format(time.RFC3339)
	case issuance.OperationRejected:
		resp["cbte_type"] = op.CbteType
		resp["pos_number"] = op.PosNumber
		resp["issue_date"] = op.IssueDate.Format("20060102")
		if op.ErrorCode != nil {
			resp["error_code"] = *op.ErrorCode
		}
		if op.ErrorMessage != nil {
			resp["error_message"] = *op.ErrorMessage
		}
	case issuance.OperationUncertain:
		// minimal
	case issuance.OperationAuthorized:
		resp["cbte_type"] = op.CbteType
		resp["pos_number"] = op.PosNumber
		resp["issue_date"] = op.IssueDate.Format("20060102")
		inv, err := issuance.NewInvoiceRepository().GetByOperation(r.Context(), tx, op.ID)
		if err == nil {
			resp["invoice"] = map[string]any{
				"cbte_number":         inv.CbteNumber,
				"cae":                 inv.CAE,
				"cae_expiration_date": inv.CAEExpirationDate.Format("20060102"),
				"total_amount":        inv.TotalAmount,
			}
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
