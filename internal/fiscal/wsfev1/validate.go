package wsfev1

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ValidationError describes one local fiscal validation failure.
type ValidationError struct {
	Field   string
	Code    string
	Message string
}

// ValidationErrors is a deterministic collection of validation failures.
type ValidationErrors []ValidationError

func (errors ValidationErrors) Error() string {
	if len(errors) == 0 {
		return ""
	}
	parts := make([]string, 0, len(errors))
	for _, err := range errors {
		parts = append(parts, fmt.Sprintf("%s: %s", err.Field, err.Message))
	}
	return strings.Join(parts, "; ")
}

const (
	validationCodeInvalidCbteType     = "wsfev1.validation.invalid_cbte_type"
	validationCodeInvalidPosNumber    = "wsfev1.validation.invalid_pos_number"
	validationCodeInvalidCbteNumber   = "wsfev1.validation.invalid_cbte_number"
	validationCodeInvalidCantReg      = "wsfev1.validation.invalid_cant_reg"
	validationCodeInvalidDate         = "wsfev1.validation.invalid_date"
	validationCodeInvalidConcept      = "wsfev1.validation.invalid_concept"
	validationCodeInvalidServiceDates = "wsfev1.validation.invalid_service_dates"
	validationCodeInvalidCurrency     = "wsfev1.validation.invalid_currency"
	validationCodeInvalidAmount       = "wsfev1.validation.invalid_amount"
	validationCodeInvalidComposition  = "wsfev1.validation.invalid_composition"
	validationCodeInvalidIVA          = "wsfev1.validation.invalid_iva"
	validationCodeInvalidTribute      = "wsfev1.validation.invalid_tribute"
	validationCodeInvalidAssociated   = "wsfev1.validation.invalid_associated_invoice"
	validationCodeInvalidOptional     = "wsfev1.validation.invalid_optional"
	validationCodeInvalidConditionIVA = "wsfev1.validation.invalid_condition_iva"
	validationCodeInvalidStructure    = "wsfev1.validation.invalid_structure"
)

var (
	allowedCbteTypes = map[int]bool{
		1: true, 2: true, 3: true,
		6: true, 7: true, 8: true,
		11: true, 12: true, 13: true,
	}
	cbteTypeGroup = map[int]int{
		1: 1, 2: 1, 3: 1,
		6: 2, 7: 2, 8: 2,
		11: 3, 12: 3, 13: 3,
	}
	creditOrDebitTypes = map[int]bool{
		2: true, 3: true, 7: true, 8: true, 12: true, 13: true,
	}
	invoiceTypes = map[int]bool{
		1: true, 6: true, 11: true,
	}
	cTypes = map[int]bool{
		11: true, 12: true, 13: true,
	}
	allowedAliquotIDs = map[int]bool{
		3: true, 4: true, 5: true, 6: true, 8: true, 9: true,
	}
	allowedConditionIVA = map[int]bool{
		1: true, 4: true, 5: true, 6: true, 7: true,
		8: true, 9: true, 10: true, 13: true, 15: true, 16: true,
	}
	// aliquotRateBasisPoints stores rate * 10000 for exact decimal checks.
	aliquotRateBasisPoints = map[int]int64{
		3: 0,
		4: 1050,
		5: 2100,
		6: 2700,
		8: 500,
		9: 250,
	}
	datePattern   = regexp.MustCompile(`^[0-9]{8}$`)
	amountPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.[0-9]{2}$`)
)

// ValidateFECAESolicitarRequest validates one FECAESolicitar request locally.
func ValidateFECAESolicitarRequest(req FECAESolicitarRequest) ValidationErrors {
	var errors ValidationErrors
	cab := req.FeCAEReq.FeCabReq

	if cab.CantReg != 1 {
		errors = append(errors, ValidationError{
			Field:   "FeCabReq.CantReg",
			Code:    validationCodeInvalidCantReg,
			Message: "CantReg must be 1",
		})
	}
	if !allowedCbteTypes[cab.CbteTipo] {
		errors = append(errors, ValidationError{
			Field:   "FeCabReq.CbteTipo",
			Code:    validationCodeInvalidCbteType,
			Message: "comprobante type is not allowed by the MVP",
		})
		// Stop further dependent validation when the type is unknown.
		return errors
	}
	if cab.PtoVta < 1 || cab.PtoVta > 99998 {
		errors = append(errors, ValidationError{
			Field:   "FeCabReq.PtoVta",
			Code:    validationCodeInvalidPosNumber,
			Message: "punto de venta must be between 1 and 99998",
		})
	}
	if len(req.FeCAEReq.FeDetReq) != 1 {
		errors = append(errors, ValidationError{
			Field:   "FeDetReq",
			Code:    validationCodeInvalidStructure,
			Message: "exactly one detail is required",
		})
		return errors
	}
	detail := req.FeCAEReq.FeDetReq[0]

	if detail.CbteDesde <= 0 || detail.CbteHasta <= 0 || detail.CbteDesde != detail.CbteHasta {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.CbteDesde",
			Code:    validationCodeInvalidCbteNumber,
			Message: "CbteDesde and CbteHasta must be equal and positive",
		})
	}
	if detail.Concepto < 1 || detail.Concepto > 3 {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.Concepto",
			Code:    validationCodeInvalidConcept,
			Message: "concept must be 1, 2 or 3",
		})
	}
	if err := validateDate(detail.CbteFch); err != nil {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.CbteFch",
			Code:    validationCodeInvalidDate,
			Message: err.Error(),
		})
	}
	if detail.DocTipo <= 0 {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.DocTipo",
			Code:    validationCodeInvalidStructure,
			Message: "DocTipo is required",
		})
	}
	if detail.DocNro < 0 {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.DocNro",
			Code:    validationCodeInvalidStructure,
			Message: "DocNro cannot be negative",
		})
	}
	// Coherence between comprobante type and receptor document.
	if err := validateDocumentCoherence(cab.CbteTipo, detail.DocTipo, detail.DocNro); err != nil {
		errors = append(errors, *err)
	}

	// Service dates.
	if detail.Concepto == 1 {
		if detail.FchServDesde != "" || detail.FchServHasta != "" || detail.FchVtoPago != "" {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.FchServDesde",
				Code:    validationCodeInvalidServiceDates,
				Message: "service dates must be omitted for products",
			})
		}
	} else {
		if err := validateDate(detail.FchServDesde); err != nil {
			errors = append(errors, ValidationError{Field: "FECAEDetRequest.FchServDesde", Code: validationCodeInvalidDate, Message: err.Error()})
		}
		if err := validateDate(detail.FchServHasta); err != nil {
			errors = append(errors, ValidationError{Field: "FECAEDetRequest.FchServHasta", Code: validationCodeInvalidDate, Message: err.Error()})
		}
		if err := validateDate(detail.FchVtoPago); err != nil {
			errors = append(errors, ValidationError{Field: "FECAEDetRequest.FchVtoPago", Code: validationCodeInvalidDate, Message: err.Error()})
		}
		if detail.FchServDesde != "" && detail.FchServHasta != "" {
			if detail.FchServDesde > detail.FchServHasta {
				errors = append(errors, ValidationError{
					Field:   "FECAEDetRequest.FchServDesde",
					Code:    validationCodeInvalidServiceDates,
					Message: "FchServDesde must be on or before FchServHasta",
				})
			}
		}
		if detail.FchServHasta != "" && detail.FchVtoPago != "" {
			if detail.FchVtoPago < detail.FchServHasta {
				errors = append(errors, ValidationError{
					Field:   "FECAEDetRequest.FchVtoPago",
					Code:    validationCodeInvalidServiceDates,
					Message: "FchVtoPago must be on or after FchServHasta",
				})
			}
		}
	}

	if detail.MonId != "PES" {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.MonId",
			Code:    validationCodeInvalidCurrency,
			Message: "only PES is allowed in the MVP",
		})
	}
	if detail.MonCotiz != "1" {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.MonCotiz",
			Code:    validationCodeInvalidCurrency,
			Message: "MonCotiz must be 1 in the MVP",
		})
	}

	// Amounts.
	amounts := []struct {
		field string
		value string
	}{
		{"ImpTotal", detail.ImpTotal},
		{"ImpTotConc", detail.ImpTotConc},
		{"ImpNeto", detail.ImpNeto},
		{"ImpOpEx", detail.ImpOpEx},
		{"ImpIVA", detail.ImpIVA},
		{"ImpTrib", detail.ImpTrib},
	}
	parsed := map[string]int64{}
	for _, amount := range amounts {
		value, ok := parseAmount(detail, amount.field, amount.value)
		if !ok {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest." + amount.field,
				Code:    validationCodeInvalidAmount,
				Message: "amount must use two decimals and be non-negative",
			})
			continue
		}
		parsed[amount.field] = value
	}
	// Composition only when all amounts parsed.
	if len(parsed) == len(amounts) {
		if parsed["ImpTotal"] != parsed["ImpTotConc"]+parsed["ImpNeto"]+parsed["ImpOpEx"]+parsed["ImpIVA"]+parsed["ImpTrib"] {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.ImpTotal",
				Code:    validationCodeInvalidComposition,
				Message: "ImpTotal must equal ImpTotConc + ImpNeto + ImpOpEx + ImpIVA + ImpTrib",
			})
		}
	}

	// IVA.
	if cTypes[cab.CbteTipo] {
		if detail.ImpIVA != "0.00" {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.ImpIVA",
				Code:    validationCodeInvalidIVA,
				Message: "type C comprobantes must not discriminate IVA",
			})
		}
		if len(detail.Iva) > 0 {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.Iva",
				Code:    validationCodeInvalidIVA,
				Message: "type C comprobantes must not include IVA detail",
			})
		}
	}
	ivaSum := int64(0)
	seenAliquots := map[int]bool{}
	for i, item := range detail.Iva {
		if !allowedAliquotIDs[item.Id] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Iva[%d].Id", i),
				Code:    validationCodeInvalidIVA,
				Message: "aliquot id is not allowed",
			})
			continue
		}
		if seenAliquots[item.Id] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Iva[%d].Id", i),
				Code:    validationCodeInvalidIVA,
				Message: "duplicate aliquot id",
			})
		}
		seenAliquots[item.Id] = true
		base, ok1 := parseAmount(detail, "Iva.BaseImp", item.BaseImp)
		importe, ok2 := parseAmount(detail, "Iva.Importe", item.Importe)
		if !ok1 || !ok2 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Iva[%d]", i),
				Code:    validationCodeInvalidAmount,
				Message: "base and importe must use two decimals",
			})
			continue
		}
		if base < 0 || importe < 0 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Iva[%d]", i),
				Code:    validationCodeInvalidAmount,
				Message: "base and importe cannot be negative",
			})
			continue
		}
		expected := base * aliquotRateBasisPoints[item.Id] / 10000
		// Rounding to nearest cent for the .5 case.
		if base*aliquotRateBasisPoints[item.Id]%10000 >= 5000 {
			expected++
		}
		if importe != expected {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Iva[%d].Importe", i),
				Code:    validationCodeInvalidIVA,
				Message: "importe does not match base and aliquot",
			})
		}
		ivaSum += importe
	}
	if len(detail.Iva) > 0 && parsed["ImpIVA"] != ivaSum {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.ImpIVA",
			Code:    validationCodeInvalidIVA,
			Message: "ImpIVA must equal the sum of IVA importes",
		})
	}
	if parsed["ImpIVA"] != 0 && len(detail.Iva) == 0 {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.Iva",
			Code:    validationCodeInvalidIVA,
			Message: "IVA detail is required when ImpIVA is not zero",
		})
	}

	// Tributes.
	tributeSum := int64(0)
	seenTributes := map[int]bool{}
	for i, item := range detail.Tributos {
		if item.Id <= 0 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d].Id", i),
				Code:    validationCodeInvalidTribute,
				Message: "tribute id must be positive",
			})
		}
		if seenTributes[item.Id] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d].Id", i),
				Code:    validationCodeInvalidTribute,
				Message: "duplicate tribute id",
			})
		}
		seenTributes[item.Id] = true
		if strings.TrimSpace(item.Desc) == "" {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d].Desc", i),
				Code:    validationCodeInvalidTribute,
				Message: "description is required",
			})
		}
		base, ok1 := parseAmount(detail, "Tributo.BaseImp", item.BaseImp)
		al, ok2 := parseDecimal(item.Alic)
		importe, ok3 := parseAmount(detail, "Tributo.Importe", item.Importe)
		if !ok1 || !ok2 || !ok3 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d]", i),
				Code:    validationCodeInvalidAmount,
				Message: "base, aliquot and importe must use two decimals",
			})
			continue
		}
		if base < 0 || importe < 0 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d]", i),
				Code:    validationCodeInvalidAmount,
				Message: "base and importe cannot be negative",
			})
			continue
		}
		if al != 0 {
			// Recompute with integer arithmetic: importe_cents = base_cents * al_bps / 10000, rounded.
			expectedCents := (base*int64(al) + 5000) / 10000
			if importe != expectedCents {
				errors = append(errors, ValidationError{
					Field:   fmt.Sprintf("FECAEDetRequest.Tributos[%d].Importe", i),
					Code:    validationCodeInvalidTribute,
					Message: "importe does not match base and aliquot",
				})
			}
		}
		tributeSum += importe
	}
	if len(detail.Tributos) > 0 && parsed["ImpTrib"] != tributeSum {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.ImpTrib",
			Code:    validationCodeInvalidTribute,
			Message: "ImpTrib must equal the sum of tribute importes",
		})
	}
	if parsed["ImpTrib"] != 0 && len(detail.Tributos) == 0 {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.Tributos",
			Code:    validationCodeInvalidTribute,
			Message: "tribute detail is required when ImpTrib is not zero",
		})
	}

	// Associated comprobantes.
	if creditOrDebitTypes[cab.CbteTipo] {
		if len(detail.CbtesAsoc) == 0 {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.CbtesAsoc",
				Code:    validationCodeInvalidAssociated,
				Message: "associated comprobante is required for credit/debit notes",
			})
		}
	} else {
		if len(detail.CbtesAsoc) > 0 {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.CbtesAsoc",
				Code:    validationCodeInvalidAssociated,
				Message: "associated comprobantes are not allowed for invoices",
			})
		}
	}
	for i, assoc := range detail.CbtesAsoc {
		if !allowedCbteTypes[assoc.Tipo] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.CbtesAsoc[%d].Tipo", i),
				Code:    validationCodeInvalidAssociated,
				Message: "associated comprobante type is not allowed",
			})
			continue
		}
		if cbteTypeGroup[assoc.Tipo] != cbteTypeGroup[cab.CbteTipo] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.CbtesAsoc[%d].Tipo", i),
				Code:    validationCodeInvalidAssociated,
				Message: "associated comprobante must have the same letter",
			})
		}
		if assoc.PtoVta < 1 || assoc.PtoVta > 99998 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.CbtesAsoc[%d].PtoVta", i),
				Code:    validationCodeInvalidPosNumber,
				Message: "punto de venta must be between 1 and 99998",
			})
		}
		if assoc.Nro <= 0 {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.CbtesAsoc[%d].Nro", i),
				Code:    validationCodeInvalidCbteNumber,
				Message: "comprobante number must be positive",
			})
		}
		if assoc.CbteFch != "" {
			if err := validateDate(assoc.CbteFch); err != nil {
				errors = append(errors, ValidationError{
					Field:   fmt.Sprintf("FECAEDetRequest.CbtesAsoc[%d].CbteFch", i),
					Code:    validationCodeInvalidDate,
					Message: err.Error(),
				})
			}
		}
	}

	// Opcionales.
	for i, opt := range detail.Opcionales {
		if strings.TrimSpace(opt.Id) == "" {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Opcionales[%d].Id", i),
				Code:    validationCodeInvalidOptional,
				Message: "optional id is required",
			})
		}
		if strings.TrimSpace(opt.Valor) == "" {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("FECAEDetRequest.Opcionales[%d].Valor", i),
				Code:    validationCodeInvalidOptional,
				Message: "optional value is required",
			})
		}
	}

	// PeriodoAsoc.
	if detail.PeriodoAsoc != nil {
		if err := validateDate(detail.PeriodoAsoc.FchDesde); err != nil {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.PeriodoAsoc.FchDesde",
				Code:    validationCodeInvalidDate,
				Message: err.Error(),
			})
		}
		if err := validateDate(detail.PeriodoAsoc.FchHasta); err != nil {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.PeriodoAsoc.FchHasta",
				Code:    validationCodeInvalidDate,
				Message: err.Error(),
			})
		}
		if detail.PeriodoAsoc.FchDesde != "" && detail.PeriodoAsoc.FchHasta != "" {
			if detail.PeriodoAsoc.FchDesde > detail.PeriodoAsoc.FchHasta {
				errors = append(errors, ValidationError{
					Field:   "FECAEDetRequest.PeriodoAsoc.FchDesde",
					Code:    validationCodeInvalidDate,
					Message: "FchDesde must be on or before FchHasta",
				})
			}
		}
	}

	// Condicion IVA receptor.
	if detail.CondicionIVAReceptorId != 0 {
		if !allowedConditionIVA[detail.CondicionIVAReceptorId] {
			errors = append(errors, ValidationError{
				Field:   "FECAEDetRequest.CondicionIVAReceptorId",
				Code:    validationCodeInvalidConditionIVA,
				Message: "condicion IVA receptor is not allowed",
			})
		}
	} else {
		errors = append(errors, ValidationError{
			Field:   "FECAEDetRequest.CondicionIVAReceptorId",
			Code:    validationCodeInvalidConditionIVA,
			Message: "CondicionIVAReceptorId is required",
		})
	}

	return errors
}

func validateDate(value string) error {
	if !datePattern.MatchString(value) {
		return fmt.Errorf("date must have format yyyyMMdd")
	}
	if _, err := time.Parse("20060102", value); err != nil {
		return fmt.Errorf("date is not a valid calendar date")
	}
	return nil
}

func parseAmount(detail FECAEDetRequest, field, value string) (int64, bool) {
	_ = detail
	_ = field
	if !amountPattern.MatchString(value) {
		return 0, false
	}
	// Remove decimal point and parse cents.
	normalized := strings.Replace(value, ".", "", 1)
	cents, err := strconv.ParseInt(normalized, 10, 64)
	if err != nil {
		return 0, false
	}
	if cents < 0 {
		return 0, false
	}
	return cents, true
}

func parseDecimal(value string) (int64, bool) {
	if !amountPattern.MatchString(value) {
		return 0, false
	}
	normalized := strings.Replace(value, ".", "", 1)
	cents, err := strconv.ParseInt(normalized, 10, 64)
	if err != nil {
		return 0, false
	}
	return cents, true
}

func validateDocumentCoherence(cbteType, docTipo int, docNro int64) *ValidationError {
	// Minimal structural coherence without inventing business rules.
	if docTipo <= 0 {
		return nil // already reported
	}
	if docNro < 0 {
		return nil // already reported
	}
	// Consumidor final (docTipo 99) requires DocNro 0.
	if docTipo == 99 && docNro != 0 {
		return &ValidationError{
			Field:   "FECAEDetRequest.DocNro",
			Code:    validationCodeInvalidStructure,
			Message: "DocNro must be 0 for consumidor final",
		}
	}
	// Non-consumidor final requires a positive document number.
	if docTipo != 99 && docNro <= 0 {
		return &ValidationError{
			Field:   "FECAEDetRequest.DocNro",
			Code:    validationCodeInvalidStructure,
			Message: "DocNro must be positive",
		}
	}
	_ = cbteType
	return nil
}
