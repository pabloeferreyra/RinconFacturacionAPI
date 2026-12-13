package wsfev1

import (
	"strings"
	"testing"
)

func validRequest() FECAESolicitarRequest {
	return FECAESolicitarRequest{
		FeCAEReq: FeCAEReq{
			FeCabReq: FeCabReq{CantReg: 1, PtoVta: 1, CbteTipo: 1},
			FeDetReq: []FECAEDetRequest{{
				Concepto:               1,
				DocTipo:                80,
				DocNro:                 20123456789,
				CbteDesde:              1,
				CbteHasta:              1,
				CbteFch:                "20261213",
				ImpTotal:               "121.00",
				ImpTotConc:             "0.00",
				ImpNeto:                "100.00",
				ImpOpEx:                "0.00",
				ImpIVA:                 "21.00",
				ImpTrib:                "0.00",
				MonId:                  "PES",
				MonCotiz:               "1",
				CondicionIVAReceptorId: 1,
				Iva:                    []AlicIva{{Id: 5, BaseImp: "100.00", Importe: "21.00"}},
			}},
		},
	}
}

func TestValidateValidRequest(t *testing.T) {
	if errs := ValidateFECAESolicitarRequest(validRequest()); len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
}

func TestValidateInvalidCbteType(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 99
	errs := ValidateFECAESolicitarRequest(req)
	if len(errs) == 0 || errs[0].Code != validationCodeInvalidCbteType {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateInvalidPos(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeCabReq.PtoVta = 0
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidPosNumber) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateInvalidCantReg(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeCabReq.CantReg = 2
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidCantReg) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateCbteNumbers(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].CbteDesde = 1
	req.FeCAEReq.FeDetReq[0].CbteHasta = 2
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidCbteNumber) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateDate(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].CbteFch = "20261340"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidDate) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateConceptServiceDates(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].Concepto = 2
	// missing service dates
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidDate) {
		t.Fatalf("errs = %v", errs)
	}
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].Concepto = 2
	req.FeCAEReq.FeDetReq[0].FchServDesde = "20261201"
	req.FeCAEReq.FeDetReq[0].FchServHasta = "20261213"
	req.FeCAEReq.FeDetReq[0].FchVtoPago = "20261220"
	if errs := ValidateFECAESolicitarRequest(req); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	// product with service dates
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].FchServDesde = "20261201"
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidServiceDates) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateCurrency(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].MonId = "DOL"
	req.FeCAEReq.FeDetReq[0].MonCotiz = "1.5"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidCurrency) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateComposition(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].ImpTotal = "120.00"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidComposition) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateIVA(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].Iva[0].Importe = "20.00"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidIVA) {
		t.Fatalf("errs = %v", errs)
	}
	// duplicate aliquot
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].Iva = append(req.FeCAEReq.FeDetReq[0].Iva, AlicIva{Id: 5, BaseImp: "10.00", Importe: "2.10"})
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidIVA) {
		t.Fatalf("errs = %v", errs)
	}
	// ImpIVA nonzero but no detail
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].Iva = nil
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidIVA) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateTributes(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].ImpTrib = "3.00"
	req.FeCAEReq.FeDetReq[0].ImpTotal = "124.00"
	req.FeCAEReq.FeDetReq[0].Tributos = []Tributo{{Id: 1, Desc: "Perc", BaseImp: "100.00", Alic: "3.00", Importe: "3.00"}}
	if errs := ValidateFECAESolicitarRequest(req); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	// mismatch
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].ImpTrib = "3.00"
	req.FeCAEReq.FeDetReq[0].ImpTotal = "124.00"
	req.FeCAEReq.FeDetReq[0].Tributos = []Tributo{{Id: 1, Desc: "Perc", BaseImp: "100.00", Alic: "3.00", Importe: "2.00"}}
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidTribute) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateAssociated(t *testing.T) {
	// credit note requires associated
	req := validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 3
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidAssociated) {
		t.Fatalf("errs = %v", errs)
	}
	req = validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 3
	req.FeCAEReq.FeDetReq[0].CbtesAsoc = []CbteAsoc{{Tipo: 1, PtoVta: 1, Nro: 10}}
	if errs := ValidateFECAESolicitarRequest(req); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	// invoice cannot have associated
	req = validRequest()
	req.FeCAEReq.FeDetReq[0].CbtesAsoc = []CbteAsoc{{Tipo: 1, PtoVta: 1, Nro: 10}}
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidAssociated) {
		t.Fatalf("errs = %v", errs)
	}
	// mismatched letter
	req = validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 8
	req.FeCAEReq.FeDetReq[0].CbtesAsoc = []CbteAsoc{{Tipo: 1, PtoVta: 1, Nro: 10}}
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidAssociated) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateTypeCNoIVA(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 11
	req.FeCAEReq.FeDetReq[0].ImpIVA = "0.00"
	req.FeCAEReq.FeDetReq[0].Iva = nil
	req.FeCAEReq.FeDetReq[0].ImpTotal = "100.00"
	req.FeCAEReq.FeDetReq[0].ImpNeto = "100.00"
	if errs := ValidateFECAESolicitarRequest(req); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	req = validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 11
	req.FeCAEReq.FeDetReq[0].ImpIVA = "21.00"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidIVA) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateConsumidorFinal(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].DocTipo = 99
	req.FeCAEReq.FeDetReq[0].DocNro = 5
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidStructure) {
		t.Fatalf("errs = %v", errs)
	}
	req.FeCAEReq.FeDetReq[0].DocNro = 0
	if errs := ValidateFECAESolicitarRequest(req); hasCode(errs, validationCodeInvalidStructure) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateConditionIVA(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].CondicionIVAReceptorId = 0
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidConditionIVA) {
		t.Fatalf("errs = %v", errs)
	}
	req.FeCAEReq.FeDetReq[0].CondicionIVAReceptorId = 99
	errs = ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidConditionIVA) {
		t.Fatalf("errs = %v", errs)
	}
}

func TestValidateDecimalPrecision(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeDetReq[0].ImpTotal = "121.0"
	errs := ValidateFECAESolicitarRequest(req)
	if !hasCode(errs, validationCodeInvalidAmount) {
		t.Fatalf("errs = %v", errs)
	}
}

func hasCode(errs ValidationErrors, code string) bool {
	for _, err := range errs {
		if err.Code == code {
			return true
		}
	}
	return false
}

func TestValidateErrorsImplementError(t *testing.T) {
	req := validRequest()
	req.FeCAEReq.FeCabReq.CbteTipo = 99
	err := ValidateFECAESolicitarRequest(req)
	if !strings.Contains(err.Error(), "comprobante type") {
		t.Fatalf("error string = %q", err.Error())
	}
}
