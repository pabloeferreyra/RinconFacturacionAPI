package wsfev1

import (
	"time"
)

// FECAESolicitarOutcome is the typed fiscal decision produced by the
// interpreter.
type FECAESolicitarOutcome string

const (
	FECAESolicitarOutcomeAuthorized FECAESolicitarOutcome = "authorized"
	FECAESolicitarOutcomeRejected   FECAESolicitarOutcome = "rejected"
	FECAESolicitarOutcomeUncertain  FECAESolicitarOutcome = "uncertain"
)

// FECAESolicitarExpected carries the fiscal context that the caller already
// validated before transmission. The issuer CUIT is preserved as operation
// context; it is not compared with a non-existent response field.
type FECAESolicitarExpected struct {
	IssuerCUIT string
	PosNumber  int
	CbteType   int
	CbteNumber int64
	CantReg    int
}

// FECAESolicitarContext is an alias for FECAESolicitarExpected.
type FECAESolicitarContext = FECAESolicitarExpected

// FECAESolicitarDecision is the pure, deterministic interpretation of one
// FECAESolicitar response.
type FECAESolicitarDecision struct {
	Outcome        FECAESolicitarOutcome
	Decision       FECAESolicitarOutcome
	Status         FECAESolicitarOutcome
	Classification FECAESolicitarOutcome

	Authorized bool
	Rejected   bool
	Uncertain  bool

	IssuerCUIT string

	ARCAResult        string
	HeaderResult      string
	DetailResult      string
	Reproceso         string
	UncertaintyReason string
	Reason            string

	PtoVta    int
	CbteType  int
	CbteDesde int64
	CbteHasta int64
	CbteFch   string
	CantReg   int
	DocTipo   int
	DocNro    int64
	Concepto  int

	CAE               string
	CodAutorizacion   string
	AuthorizationCode string
	CAEExpiration     string
	CAEExpirationDate string
	FchVto            string
	Vto               string

	Observations []Obs
	Errors       []Err
	Events       []Evt

	FeCabResp FeCabResp
	Detail    FECAEDetResponse
}

// FECAEInterpretation is an alias for FECAESolicitarDecision.
type FECAEInterpretation = FECAESolicitarDecision

// InterpretFECAESolicitarResponse interprets one parsed WSFEv1 response without
// side effects.
func InterpretFECAESolicitarResponse(response FECAESolicitarResponse, expected FECAESolicitarExpected) FECAESolicitarDecision {
	return interpretFECAESolicitar(response, expected)
}

// InterpretFECAEResponse is an alias for InterpretFECAESolicitarResponse.
func InterpretFECAEResponse(response FECAESolicitarResponse, expected FECAESolicitarExpected) FECAESolicitarDecision {
	return interpretFECAESolicitar(response, expected)
}

// ClassifyFECAESolicitarResponse is an alias for InterpretFECAESolicitarResponse.
func ClassifyFECAESolicitarResponse(response FECAESolicitarResponse, expected FECAESolicitarExpected) FECAESolicitarDecision {
	return interpretFECAESolicitar(response, expected)
}

func interpretFECAESolicitar(response FECAESolicitarResponse, expected FECAESolicitarExpected) FECAESolicitarDecision {
	if expected.CantReg == 0 {
		expected.CantReg = 1
	}

	result := response.Result
	cab := result.FeCabResp

	decision := FECAESolicitarDecision{
		IssuerCUIT:   expected.IssuerCUIT,
		ARCAResult:   cab.Resultado,
		HeaderResult: cab.Resultado,
		Reproceso:    cab.Reproceso,
		PtoVta:       cab.PtoVta,
		CbteType:     cab.CbteTipo,
		CantReg:      cab.CantReg,
		FeCabResp:    cab,
		Errors:       append([]Err(nil), result.Errors...),
		Events:       append([]Evt(nil), result.Events...),
	}

	var detail FECAEDetResponse
	hasDetail := len(result.FeDetResp) == 1
	if hasDetail {
		detail = result.FeDetResp[0]
		decision.Detail = detail
		decision.DetailResult = detail.Resultado
		decision.Observations = append([]Obs(nil), detail.Observaciones...)
		decision.CbteDesde = detail.CbteDesde
		decision.CbteHasta = detail.CbteHasta
		decision.CbteFch = detail.CbteFch
		decision.DocTipo = detail.DocTipo
		decision.DocNro = detail.DocNro
		decision.Concepto = detail.Concepto
		decision.CAE = detail.CodAutorizacion
		decision.CodAutorizacion = detail.CodAutorizacion
		decision.AuthorizationCode = detail.CodAutorizacion
		decision.CAEExpiration = detail.FchVto
		decision.CAEExpirationDate = detail.FchVto
		decision.FchVto = detail.FchVto
		decision.Vto = detail.FchVto
	}

	reason := ""
	uncertain := false

	if !hasDetail {
		uncertain = true
		reason = "expected exactly one comprobante detail"
	}
	if !uncertain && cab.CantReg != expected.CantReg {
		uncertain = true
		reason = "header CantReg does not match the expected count"
	}
	if !uncertain && len(result.FeDetResp) != expected.CantReg {
		uncertain = true
		reason = "detail count does not match the expected count"
	}
	if !uncertain && cab.PtoVta != expected.PosNumber {
		uncertain = true
		reason = "point of sale does not match the request"
	}
	if !uncertain && cab.CbteTipo != expected.CbteType {
		uncertain = true
		reason = "comprobante type does not match the request"
	}
	if !uncertain && hasDetail && cab.Resultado != detail.Resultado {
		uncertain = true
		reason = "header and detail results do not match"
	}
	if !uncertain && hasDetail {
		if detail.CbteDesde <= 0 || detail.CbteHasta <= 0 || detail.CbteDesde != detail.CbteHasta {
			uncertain = true
			reason = "comprobante numbers are invalid or inconsistent"
		}
		if !uncertain && detail.CbteDesde != expected.CbteNumber {
			uncertain = true
			reason = "comprobante number does not match the request"
		}
		if !uncertain && detail.CbteHasta != expected.CbteNumber {
			uncertain = true
			reason = "comprobante number does not match the request"
		}
	}

	headerResult := cab.Resultado
	detailResult := ""
	if hasDetail {
		detailResult = detail.Resultado
	}

	if !uncertain && headerResult == "A" && detailResult == "A" {
		if decision.CAE == "" {
			uncertain = true
			reason = "authorized response has no CAE"
		}
		if !uncertain {
			if _, ok := parseCAEExpirationDate(decision.CAEExpiration); !ok {
				uncertain = true
				reason = "authorized response has an invalid CAE expiration date"
			}
		}
		if !uncertain && len(result.Errors) > 0 {
			uncertain = true
			reason = "authorized response contains ARCA errors"
		}
	}

	if !uncertain && (headerResult == "P" || detailResult == "P") {
		uncertain = true
		reason = "ARCA returned a pending result"
	}

	if !uncertain && headerResult != "A" && headerResult != "R" {
		uncertain = true
		reason = "ARCA returned an unrecognized result"
	}
	if !uncertain && hasDetail && detailResult != "A" && detailResult != "R" && detailResult != "P" {
		uncertain = true
		reason = "ARCA returned an unrecognized detail result"
	}
	if !uncertain && headerResult == "R" && detailResult == "R" {
		// Conclusive rejection. CAE must not be used.
		decision.CAE = ""
		decision.CodAutorizacion = ""
		decision.AuthorizationCode = ""
	}

	outcome := FECAESolicitarOutcomeUncertain
	if !uncertain {
		switch {
		case headerResult == "A" && detailResult == "A":
			outcome = FECAESolicitarOutcomeAuthorized
		case headerResult == "R" && detailResult == "R":
			outcome = FECAESolicitarOutcomeRejected
		default:
			uncertain = true
			reason = "ARCA result cannot be classified conclusively"
			outcome = FECAESolicitarOutcomeUncertain
		}
	}

	decision.Outcome = outcome
	decision.Decision = outcome
	decision.Status = outcome
	decision.Classification = outcome
	decision.Authorized = outcome == FECAESolicitarOutcomeAuthorized
	decision.Rejected = outcome == FECAESolicitarOutcomeRejected
	decision.Uncertain = outcome == FECAESolicitarOutcomeUncertain
	if outcome == FECAESolicitarOutcomeUncertain {
		decision.UncertaintyReason = reason
		decision.Reason = reason
	}

	return decision
}

func parseCAEExpirationDate(value string) (time.Time, bool) {
	if len(value) != 8 {
		return time.Time{}, false
	}
	parsed, err := time.Parse("20060102", value)
	if err != nil {
		return time.Time{}, false
	}
	return parsed, true
}
