package wsfev1

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestBuildFECAESolicitarRequest(t *testing.T) {
	req := FECAESolicitarRequest{
		FeCAEReq: FeCAEReq{
			FeCabReq: FeCabReq{CantReg: 1, PtoVta: 1, CbteTipo: 6},
			FeDetReq: []FECAEDetRequest{{
				Concepto:               1,
				DocTipo:                80,
				DocNro:                 20123456789,
				CbteDesde:              1,
				CbteHasta:              1,
				CbteFch:                "20261213",
				ImpTotal:               "100.00",
				ImpTotConc:             "0.00",
				ImpNeto:                "100.00",
				ImpOpEx:                "0.00",
				ImpIVA:                 "0.00",
				ImpTrib:                "0.00",
				MonId:                  "PES",
				MonCotiz:               "1",
				CondicionIVAReceptorId: 5,
				Iva:                    []AlicIva{{Id: 5, BaseImp: "100.00", Importe: "0.00"}},
				Tributos:               []Tributo{{Id: 1, Desc: "Percepcion", BaseImp: "100.00", Alic: "3.00", Importe: "3.00"}},
				CbtesAsoc:              []CbteAsoc{{Tipo: 1, PtoVta: 1, Nro: 10}},
				Opcionales:             []Opcional{{Id: "27", Valor: "valor"}},
				PeriodoAsoc:            &PeriodoAsoc{FchDesde: "20261201", FchHasta: "20261213"},
				FchServDesde:           "20261201",
				FchServHasta:           "20261213",
				FchVtoPago:             "20261220",
			}},
		},
	}
	data, err := BuildFECAESolicitarRequest(req)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	text := string(data)
	for _, expected := range []string{
		"<FeCAEReq>", "<FeCabReq>", "<CantReg>1</CantReg>",
		"<CbteTipo>6</CbteTipo>", "<FECAEDetRequest>",
		"<DocNro>20123456789</DocNro>", "<ImpTotal>100.00</ImpTotal>",
		"<MonId>PES</MonId>", "<AlicIva>", "<Tributo>",
		"<CbteAsoc>", "<Opcional>", "<PeriodoAsoc>",
		"<FchServDesde>20261201</FchServDesde>",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing %q in %s", expected, text)
		}
	}
	// Well-formed fragment.
	wrapped := "<root>" + text + "</root>"
	var dummy struct{}
	if err := xml.Unmarshal([]byte(wrapped), &dummy); err != nil {
		// dummy has no fields; still checks well-formedness.
		_ = err
	}
	decoder := xml.NewDecoder(strings.NewReader(wrapped))
	for {
		if _, err := decoder.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid xml: %v", err)
		}
	}
}

func TestBuildFECAESolicitarOmitsOptionals(t *testing.T) {
	req := FECAESolicitarRequest{
		FeCAEReq: FeCAEReq{
			FeCabReq: FeCabReq{CantReg: 1, PtoVta: 1, CbteTipo: 6},
			FeDetReq: []FECAEDetRequest{{
				Concepto:   2,
				DocTipo:    99,
				DocNro:     0,
				CbteDesde:  2,
				CbteHasta:  2,
				CbteFch:    "20261213",
				ImpTotal:   "10.00",
				ImpTotConc: "0.00",
				ImpNeto:    "10.00",
				ImpOpEx:    "0.00",
				ImpIVA:     "0.00",
				ImpTrib:    "0.00",
				MonId:      "PES",
				MonCotiz:   "1",
			}},
		},
	}
	data, err := BuildFECAESolicitarRequest(req)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	text := string(data)
	for _, omitted := range []string{"FchServDesde", "FchServHasta", "FchVtoPago", "CondicionIVAReceptorId", "Iva", "Tributos", "CbtesAsoc", "Opcionales", "PeriodoAsoc"} {
		if strings.Contains(text, omitted) {
			t.Fatalf("optional %s was not omitted: %s", omitted, text)
		}
	}
}

func TestBuildFECAESolicitarSpecialChars(t *testing.T) {
	req := FECAESolicitarRequest{
		FeCAEReq: FeCAEReq{
			FeCabReq: FeCabReq{CantReg: 1, PtoVta: 1, CbteTipo: 6},
			FeDetReq: []FECAEDetRequest{{
				Concepto: 1, DocTipo: 80, DocNro: 1, CbteDesde: 1, CbteHasta: 1,
				CbteFch: "20261213", ImpTotal: "1.00", ImpTotConc: "0.00", ImpNeto: "1.00",
				ImpOpEx: "0.00", ImpIVA: "0.00", ImpTrib: "0.00", MonId: "PES", MonCotiz: "1",
				Opcionales: []Opcional{{Id: "1", Valor: "a&b<c>d"}},
			}},
		},
	}
	data, err := BuildFECAESolicitarRequest(req)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !strings.Contains(string(data), "a&amp;b&lt;c&gt;d") {
		t.Fatalf("special chars not escaped: %s", data)
	}
}

func TestBuildFECompUltimoAutorizadoRequest(t *testing.T) {
	data, err := BuildFECompUltimoAutorizadoRequest(FECompUltimoAutorizadoRequest{PtoVta: 2, CbteTipo: 6})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	text := string(data)
	if text != "<PtoVta>2</PtoVta><CbteTipo>6</CbteTipo>" {
		t.Fatalf("unexpected: %s", text)
	}
}

func TestBuildFECompConsultarRequest(t *testing.T) {
	data, err := BuildFECompConsultarRequest(FECompConsultarRequest{FeCompConsReq: FeCompConsReq{CbteTipo: 6, CbteNro: 42, PtoVta: 1}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	text := string(data)
	for _, expected := range []string{"<FeCompConsReq>", "<CbteTipo>6</CbteTipo>", "<CbteNro>42</CbteNro>", "<PtoVta>1</PtoVta>"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing %q in %s", expected, text)
		}
	}
}
