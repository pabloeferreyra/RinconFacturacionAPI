package wsfev1

import (
	"encoding/json"
	"testing"
)

func TestFECAEDetRequestJSONCompat(t *testing.T) {
	in := FECAEDetRequest{
		Concepto:               1,
		DocTipo:                80,
		DocNro:                 20123456789,
		ImpTotal:               "100.00",
		ImpTotConc:             "0.00",
		ImpNeto:                "100.00",
		ImpOpEx:                "0.00",
		ImpIVA:                 "0.00",
		ImpTrib:                "0.00",
		MonId:                  "PES",
		MonCotiz:               "1",
		CondicionIVAReceptorId: 5,
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out FECAEDetRequest
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Concepto != in.Concepto || out.DocTipo != in.DocTipo || out.DocNro != in.DocNro ||
		out.ImpTotal != in.ImpTotal || out.MonId != in.MonId || out.CondicionIVAReceptorId != in.CondicionIVAReceptorId {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", out, in)
	}
	// verify worker payload keys (snake_case) unmarshal
	payload := []byte(`{"concepto":2,"doc_tipo":99,"doc_nro":1,"imp_total":"10.00","mon_id":"PES","mon_cotiz":"1","condicion_iva_receptor_id":6}`)
	var w FECAEDetRequest
	if err := json.Unmarshal(payload, &w); err != nil {
		t.Fatal(err)
	}
	if w.Concepto != 2 || w.DocTipo != 99 || w.MonId != "PES" || w.CondicionIVAReceptorId != 6 {
		t.Fatalf("payload unmarshal mismatch: %+v", w)
	}
}
