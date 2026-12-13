package wsfev1

type FECompConsultarExpected struct {
	IssuerCUIT string
	PosNumber  int
	CbteType   int
	CbteNumber int64
	IssueDate  string
	DocTipo    int
	DocNro     int64
	ImpTotal   string
}

type FECompConsultarOutcome string

const (
	FECompConsultarOutcomeAuthorized FECompConsultarOutcome = "authorized"
	FECompConsultarOutcomeUncertain  FECompConsultarOutcome = "uncertain"
)

type FECompConsultarDecision struct {
	Outcome FECompConsultarOutcome

	Authorized bool
	Uncertain  bool
	NotFound   bool

	Reason string

	PtoVta    int
	CbteType  int
	CbteDesde int64
	CbteHasta int64
	CbteFch   string
	DocTipo   int
	DocNro    int64
	ImpTotal  string

	CAE               string
	CAEExpiration     string
	CAEExpirationDate string

	Errors []Err
	Events []Evt
}

func InterpretFECompConsultarResponse(response FECompConsultarResponse, expected FECompConsultarExpected) FECompConsultarDecision {
	decision := FECompConsultarDecision{
		Outcome: FECompConsultarOutcomeUncertain,
		Errors:  append([]Err(nil), response.Result.Errors...),
		Events:  append([]Evt(nil), response.Result.Events...),
	}

	if response.Result.ResultGet == nil {
		decision.Uncertain = true
		decision.NotFound = len(response.Result.Errors) > 0
		decision.Reason = "ARCA did not return comprobante data"
		return decision
	}

	get := response.Result.ResultGet
	decision.PtoVta = get.PtoVta
	decision.CbteType = get.CbteTipo
	decision.CbteDesde = get.CbteDesde
	decision.CbteHasta = get.CbteHasta
	decision.CbteFch = get.CbteFch
	decision.DocTipo = get.DocTipo
	decision.DocNro = get.DocNro
	decision.ImpTotal = get.ImpTotal
	decision.CAE = get.CodAutorizacion
	decision.CAEExpiration = get.FchVto
	decision.CAEExpirationDate = get.FchVto

	uncertain := false
	reason := ""

	if len(response.Result.Errors) > 0 {
		uncertain = true
		reason = "ARCA returned errors"
	}
	if !uncertain && get.PtoVta != expected.PosNumber {
		uncertain = true
		reason = "point of sale does not match"
	}
	if !uncertain && get.CbteTipo != expected.CbteType {
		uncertain = true
		reason = "comprobante type does not match"
	}
	if !uncertain && (get.CbteDesde <= 0 || get.CbteHasta <= 0 || get.CbteDesde != get.CbteHasta) {
		uncertain = true
		reason = "comprobante numbers are invalid or inconsistent"
	}
	if !uncertain && get.CbteDesde != expected.CbteNumber {
		uncertain = true
		reason = "comprobante number does not match"
	}
	if !uncertain && expected.IssueDate != "" && get.CbteFch != expected.IssueDate {
		uncertain = true
		reason = "issue date does not match"
	}
	if !uncertain && expected.DocTipo != 0 && get.DocTipo != expected.DocTipo {
		uncertain = true
		reason = "document type does not match"
	}
	if !uncertain && expected.DocNro != 0 && get.DocNro != expected.DocNro {
		uncertain = true
		reason = "document number does not match"
	}
	if !uncertain && expected.ImpTotal != "" && get.ImpTotal != expected.ImpTotal {
		uncertain = true
		reason = "total amount does not match"
	}
	if !uncertain && get.Resultado != "A" {
		uncertain = true
		reason = "ARCA result is not authorized"
	}
	if !uncertain && get.CodAutorizacion == "" {
		uncertain = true
		reason = "authorized response has no CAE"
	}
	if !uncertain {
		if _, ok := parseCAEExpirationDate(get.FchVto); !ok {
			uncertain = true
			reason = "authorized response has an invalid CAE expiration date"
		}
	}

	if uncertain {
		decision.Uncertain = true
		decision.Reason = reason
		return decision
	}

	decision.Outcome = FECompConsultarOutcomeAuthorized
	decision.Authorized = true
	return decision
}
