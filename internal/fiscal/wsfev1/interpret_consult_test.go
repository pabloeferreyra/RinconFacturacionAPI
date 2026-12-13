package wsfev1

import "testing"

func TestInterpretFECompConsultarResponseAuthorized(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          1,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       42,
				CbteFch:         "20260102",
				DocTipo:         80,
				DocNro:          123,
				ImpTotal:        "100.00",
				Resultado:       "A",
				CodAutorizacion: "CAE123",
				FchVto:          "20260131",
			},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{
		IssuerCUIT: "20123456789",
		PosNumber:  1,
		CbteType:   1,
		CbteNumber: 42,
		IssueDate:  "20260102",
		DocTipo:    80,
		DocNro:     123,
		ImpTotal:   "100.00",
	})
	if !decision.Authorized || decision.Outcome != FECompConsultarOutcomeAuthorized {
		t.Fatalf("expected authorized, got %+v", decision)
	}
	if decision.CAE != "CAE123" || decision.CAEExpirationDate != "20260131" {
		t.Fatalf("unexpected CAE data: %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseNotFound(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			Errors: []Err{{Code: 1, Msg: "no existe"}},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42})
	if !decision.Uncertain || !decision.NotFound {
		t.Fatalf("expected uncertain not found, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseIncomplete(t *testing.T) {
	resp := FECompConsultarResponse{Result: FECompConsultarResult{}}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseIdentityMismatch(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          2,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       42,
				CbteFch:         "20260102",
				Resultado:       "A",
				CodAutorizacion: "CAE123",
				FchVto:          "20260131",
			},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42, IssueDate: "20260102"})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseBusinessError(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          1,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       42,
				CbteFch:         "20260102",
				Resultado:       "A",
				CodAutorizacion: "CAE123",
				FchVto:          "20260131",
			},
			Errors: []Err{{Code: 2, Msg: "error de negocio"}},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42, IssueDate: "20260102"})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseContradictory(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          1,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       43,
				CbteFch:         "20260102",
				Resultado:       "A",
				CodAutorizacion: "CAE123",
				FchVto:          "20260131",
			},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42, IssueDate: "20260102"})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseInvalidCAE(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          1,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       42,
				CbteFch:         "20260102",
				Resultado:       "A",
				CodAutorizacion: "",
				FchVto:          "20260131",
			},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42, IssueDate: "20260102"})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}

func TestInterpretFECompConsultarResponseInvalidExpiration(t *testing.T) {
	resp := FECompConsultarResponse{
		Result: FECompConsultarResult{
			ResultGet: &FECompConsulta{
				PtoVta:          1,
				CbteTipo:        1,
				CbteDesde:       42,
				CbteHasta:       42,
				CbteFch:         "20260102",
				Resultado:       "A",
				CodAutorizacion: "CAE123",
				FchVto:          "bad",
			},
		},
	}
	decision := InterpretFECompConsultarResponse(resp, FECompConsultarExpected{PosNumber: 1, CbteType: 1, CbteNumber: 42, IssueDate: "20260102"})
	if !decision.Uncertain {
		t.Fatalf("expected uncertain, got %+v", decision)
	}
}
