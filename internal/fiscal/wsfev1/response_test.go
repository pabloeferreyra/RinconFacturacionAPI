package wsfev1

import (
	"errors"
	"strings"
	"testing"
)

const feCaeAuthorized = `<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>A</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>A</Resultado><CodAutorizacion>12345678901234</CodAutorizacion><EmisionTipo>CAE</EmisionTipo><FchVto>20261223</FchVto><FchProceso>20261213120000</FchProceso><Observaciones><Obs><Code>10016</Code><Msg>obs</Msg></Obs></Observaciones></FECAEDetResponse></FeDetResp><Events><Evt><Code>1</Code><Msg>event</Msg></Evt></Events></FECAESolicitarResult></FECAESolicitarResponse>`

const feCaeRejected = `<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>R</Resultado><Reproceso>N</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>R</Resultado><FchProceso>20261213120000</FchProceso></FECAEDetResponse></FeDetResp><Errors><Err><Code>10016</Code><Msg>rejected</Msg></Err></Errors></FECAESolicitarResult></FECAESolicitarResponse>`

const feCaeReproceso = `<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Cuit>33693450239</Cuit><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><FchProceso>20261213120000</FchProceso><CantReg>1</CantReg><Resultado>A</Resultado><Reproceso>S</Reproceso></FeCabResp><FeDetResp><FECAEDetResponse><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><Resultado>A</Resultado><CodAutorizacion>12345678901234</CodAutorizacion><EmisionTipo>CAE</EmisionTipo><FchVto>20261223</FchVto><FchProceso>20261213120000</FchProceso></FECAEDetResponse></FeDetResp></FECAESolicitarResult></FECAESolicitarResponse>`

func TestParseFECAESolicitarAuthorized(t *testing.T) {
	resp, err := ParseFECAESolicitarResponse([]byte(feCaeAuthorized))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if resp.Result.FeCabResp.Resultado != "A" {
		t.Fatalf("resultado = %q", resp.Result.FeCabResp.Resultado)
	}
	if len(resp.Result.FeDetResp) != 1 {
		t.Fatalf("details = %d", len(resp.Result.FeDetResp))
	}
	detail := resp.Result.FeDetResp[0]
	if detail.CodAutorizacion != "12345678901234" {
		t.Fatalf("cae = %q", detail.CodAutorizacion)
	}
	if detail.FchVto != "20261223" {
		t.Fatalf("vto = %q", detail.FchVto)
	}
	if len(detail.Observaciones) != 1 {
		t.Fatalf("obs = %d", len(detail.Observaciones))
	}
	if len(resp.Result.Events) != 1 {
		t.Fatalf("events = %d", len(resp.Result.Events))
	}
}

func TestParseFECAESolicitarRejected(t *testing.T) {
	resp, err := ParseFECAESolicitarResponse([]byte(feCaeRejected))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if resp.Result.FeCabResp.Resultado != "R" {
		t.Fatalf("resultado = %q", resp.Result.FeCabResp.Resultado)
	}
	if len(resp.Result.Errors) != 1 {
		t.Fatalf("errors = %d", len(resp.Result.Errors))
	}
	if resp.Result.Errors[0].Code != 10016 {
		t.Fatalf("code = %d", resp.Result.Errors[0].Code)
	}
}

func TestParseFECAESolicitarReproceso(t *testing.T) {
	resp, err := ParseFECAESolicitarResponse([]byte(feCaeReproceso))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if resp.Result.FeCabResp.Reproceso != "S" {
		t.Fatalf("reproceso = %q", resp.Result.FeCabResp.Reproceso)
	}
}

func TestParseFECompUltimoAutorizado(t *testing.T) {
	data := `<FECompUltimoAutorizadoResponse><FECompUltimoAutorizadoResult><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><CbteNro>42</CbteNro></FECompUltimoAutorizadoResult></FECompUltimoAutorizadoResponse>`
	resp, err := ParseFECompUltimoAutorizadoResponse([]byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if resp.Result.CbteNro != 42 {
		t.Fatalf("nro = %d", resp.Result.CbteNro)
	}
	if resp.Result.PtoVta != 1 || resp.Result.CbteTipo != 6 {
		t.Fatalf("identity = %+v", resp.Result)
	}
}

func TestParseFECompConsultar(t *testing.T) {
	data := `<FECompConsultarResponse><FECompConsultarResult><ResultGet><Concepto>1</Concepto><DocTipo>80</DocTipo><DocNro>20123456789</DocNro><CbteDesde>1</CbteDesde><CbteHasta>1</CbteHasta><CbteFch>20261213</CbteFch><ImpTotal>100.00</ImpTotal><ImpTotConc>0.00</ImpTotConc><ImpNeto>100.00</ImpNeto><ImpOpEx>0.00</ImpOpEx><ImpIVA>0.00</ImpIVA><ImpTrib>0.00</ImpTrib><MonId>PES</MonId><MonCotiz>1</MonCotiz><Resultado>A</Resultado><CodAutorizacion>12345678901234</CodAutorizacion><EmisionTipo>CAE</EmisionTipo><FchVto>20261223</FchVto><FchProceso>20261213120000</FchProceso><PtoVta>1</PtoVta><CbteTipo>6</CbteTipo><Iva><AlicIva><Id>5</Id><BaseImp>100.00</BaseImp><Importe>0.00</Importe></AlicIva></Iva><Tributos><Tributo><Id>1</Id><Desc>Percepcion</Desc><BaseImp>100.00</BaseImp><Alic>3.00</Alic><Importe>3.00</Importe></Tributo></Tributos><CbtesAsoc><CbteAsoc><Tipo>1</Tipo><PtoVta>1</PtoVta><Nro>10</Nro></CbteAsoc></CbtesAsoc><Observaciones><Obs><Code>1</Code><Msg>o</Msg></Obs></Observaciones></ResultGet></FECompConsultarResult></FECompConsultarResponse>`
	resp, err := ParseFECompConsultarResponse([]byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if resp.Result.ResultGet == nil {
		t.Fatal("result get nil")
	}
	rg := *resp.Result.ResultGet
	if rg.CodAutorizacion != "12345678901234" {
		t.Fatalf("cae = %q", rg.CodAutorizacion)
	}
	if len(rg.Iva) != 1 || rg.Iva[0].Id != 5 {
		t.Fatalf("iva = %+v", rg.Iva)
	}
	if len(rg.Tributos) != 1 {
		t.Fatalf("tributos = %d", len(rg.Tributos))
	}
	if len(rg.CbtesAsoc) != 1 {
		t.Fatalf("cbtesasoc = %d", len(rg.CbtesAsoc))
	}
	if len(rg.Observaciones) != 1 {
		t.Fatalf("obs = %d", len(rg.Observaciones))
	}
}

func TestParseEmpty(t *testing.T) {
	cases := []func([]byte) error{
		func(b []byte) error { _, err := ParseFECAESolicitarResponse(b); return err },
		func(b []byte) error { _, err := ParseFECompUltimoAutorizadoResponse(b); return err },
		func(b []byte) error { _, err := ParseFECompConsultarResponse(b); return err },
	}
	for _, fn := range cases {
		if err := fn([]byte("")); err == nil {
			t.Fatal("empty accepted")
		}
		if err := fn([]byte("   ")); err == nil {
			t.Fatal("blank accepted")
		}
	}
}

func TestParseInvalidXML(t *testing.T) {
	if _, err := ParseFECAESolicitarResponse([]byte("<bad")); err == nil {
		t.Fatal("invalid xml accepted")
	}
}

func TestParseWrongRoot(t *testing.T) {
	if _, err := ParseFECAESolicitarResponse([]byte(`<Foo></Foo>`)); err == nil {
		t.Fatal("wrong root accepted")
	}
}

func TestParseWrongNamespace(t *testing.T) {
	data := `<FECAESolicitarResponse xmlns="http://example.com/"><FECAESolicitarResult><FeCabResp><Resultado>A</Resultado></FeCabResp></FECAESolicitarResult></FECAESolicitarResponse>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("wrong namespace accepted")
	}
}

func TestParseUnknownElement(t *testing.T) {
	data := `<FECAESolicitarResponse><FECAESolicitarResult><Unknown>1</Unknown><FeCabResp><Resultado>A</Resultado></FeCabResp></FECAESolicitarResult></FECAESolicitarResponse>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("unknown element accepted")
	}
}

func TestParseDuplicateScalar(t *testing.T) {
	data := `<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><Resultado>A</Resultado><Resultado>B</Resultado></FeCabResp></FECAESolicitarResult></FECAESolicitarResponse>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("duplicate scalar accepted")
	}
}

func TestParseIncomplete(t *testing.T) {
	data := `<FECAESolicitarResponse><FECAESolicitarResult></FECAESolicitarResult></FECAESolicitarResponse>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("incomplete accepted")
	}
}

func TestParseInvalidNumeric(t *testing.T) {
	data := `<FECAESolicitarResponse><FECAESolicitarResult><FeCabResp><CantReg>abc</CantReg><Resultado>A</Resultado></FeCabResp></FECAESolicitarResult></FECAESolicitarResponse>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("invalid numeric accepted")
	}
}

func TestParseTrailingContent(t *testing.T) {
	data := feCaeAuthorized + `<extra/>`
	if _, err := ParseFECAESolicitarResponse([]byte(data)); err == nil {
		t.Fatal("trailing content accepted")
	}
}

func TestParseErrorsIsMalformed(t *testing.T) {
	_, err := ParseFECAESolicitarResponse([]byte(""))
	if !errors.Is(err, errMalformed) {
		t.Fatalf("err = %v", err)
	}
	_ = strings.TrimSpace
}
