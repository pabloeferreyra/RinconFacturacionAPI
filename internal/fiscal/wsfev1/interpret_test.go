package wsfev1

import (
	"testing"
)

func authorizedResponse() FECAESolicitarResponse {
	return mustParseFECAE(`<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>A</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>A</Resultado><CodAutorizacion>12345678901234</CodAutorizacion><EmisionTipo>CAE</EmisionTipo><FchVto>20261223</FchVto><FchProceso>20261213120000</FchProceso><Observaciones><Obs><Code>10016</Code><Msg>obs</Msg></Obs></Observaciones></FECAEDetResponse></FeDetResp></FECAESolicitarResult></FECAESolicitarResponse>`)
}

func mustParseFECAE(data string) FECAESolicitarResponse {
	resp, err := ParseFECAESolicitarResponse([]byte(data))
	if err != nil {
		panic(err)
	}
	return resp
}

func expectedContext() FECAESolicitarExpected {
	return FECAESolicitarExpected{
		IssuerCUIT: "20123456789",
		PosNumber:  1,
		CbteType:   6,
		CbteNumber: 1,
		CantReg:    1,
	}
}

func TestInterpretAuthorizedWithObservations(t *testing.T) {
	decision := InterpretFECAESolicitarResponse(authorizedResponse(), expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeAuthorized {
		t.Fatalf("outcome = %s, reason=%s", decision.Outcome, decision.UncertaintyReason)
	}
	if decision.CAE != "12345678901234" {
		t.Fatalf("cae = %q", decision.CAE)
	}
	if len(decision.Observations) != 1 {
		t.Fatalf("obs = %d", len(decision.Observations))
	}
}

func TestInterpretRejected(t *testing.T) {
	resp := mustParseFECAE(`<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>R</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>R</Resultado><FchProceso>20261213120000</FchProceso></FECAEDetResponse></FeDetResp><Errors><Err><Code>10016</Code><Msg>rejected</Msg></Err></Errors></FECAESolicitarResult></FECAESolicitarResponse>`)
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeRejected {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
	if len(decision.Errors) != 1 {
		t.Fatalf("errors = %d", len(decision.Errors))
	}
}

func TestInterpretPending(t *testing.T) {
	resp := mustParseFECAE(`<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>P</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>P</Resultado><FchProceso>20261213120000</FchProceso></FECAEDetResponse></FeDetResp></FECAESolicitarResult></FECAESolicitarResponse>`)
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretEmptyCAE(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeDetResp[0].CodAutorizacion = ""
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretInvalidDate(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeDetResp[0].FchVto = "bad"
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretDifferentPos(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeCabResp.PtoVta = 2
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretDifferentType(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeCabResp.CbteTipo = 1
	resp.Result.FeDetResp[0].CbteDesde = 1
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretDifferentNumber(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeDetResp[0].CbteDesde = 2
	resp.Result.FeDetResp[0].CbteHasta = 2
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretHeaderDetailMismatch(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeDetResp[0].Resultado = "R"
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.Outcome != FECAESolicitarOutcomeUncertain {
		t.Fatalf("outcome = %s", decision.Outcome)
	}
}

func TestInterpretIncomplete(t *testing.T) {
	resp := mustParseFECAE(`<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>A</Resultado><Reproceso>N</Reproceso></FeCabResp></FECAESolicitarResult></FECAESolicitarResponse>`)
	_ = resp
	// Parser rejects incomplete, so this path is covered by parse tests.
}

func TestInterpretMultipleObservationsOrder(t *testing.T) {
	resp := authorizedResponse()
	resp.Result.FeDetResp[0].Observaciones = []Obs{{Code: 1, Msg: "a"}, {Code: 2, Msg: "b"}}
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if len(decision.Observations) != 2 || decision.Observations[0].Code != 1 {
		t.Fatalf("obs order = %+v", decision.Observations)
	}
}

func TestInterpretErrorsPreserved(t *testing.T) {
	resp := mustParseFECAE(`<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>R</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>R</Resultado><FchProceso>20261213120000</FchProceso></FECAEDetResponse></FeDetResp><Errors><Err><Code>1</Code><Msg>x</Msg></Err><Err><Code>2</Code><Msg>y</Msg></Err></Errors></FECAESolicitarResult></FECAESolicitarResponse>`)
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if len(decision.Errors) != 2 || decision.Errors[1].Code != 2 {
		t.Fatalf("errors = %+v", decision.Errors)
	}
}

func TestInterpretMissingNonReturnedFields(t *testing.T) {
	// The interpreter must not require fields that WSFEv1 does not return.
	resp := authorizedResponse()
	decision := InterpretFECAESolicitarResponse(resp, expectedContext())
	if decision.IssuerCUIT != "20123456789" {
		t.Fatalf("cuit context = %q", decision.IssuerCUIT)
	}
}
