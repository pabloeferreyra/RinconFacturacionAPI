package wsfev1

import (
	"bytes"
	"encoding/xml"
	"fmt"
)

// BuildFECAESolicitarRequest serializes the parameters fragment.
func BuildFECAESolicitarRequest(req FECAESolicitarRequest) ([]byte, error) {
	return marshalValue(req.FeCAEReq)
}

// BuildFECompUltimoAutorizadoRequest serializes the parameters fragment.
func BuildFECompUltimoAutorizadoRequest(req FECompUltimoAutorizadoRequest) ([]byte, error) {
	type params struct {
		XMLName  xml.Name `xml:"params"`
		PtoVta   int      `xml:"PtoVta"`
		CbteTipo int      `xml:"CbteTipo"`
	}
	data, err := xml.Marshal(params{PtoVta: req.PtoVta, CbteTipo: req.CbteTipo})
	if err != nil {
		return nil, fmt.Errorf("wsfev1: serialization error: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte("<params>"))
	data = bytes.TrimSuffix(data, []byte("</params>"))
	return data, nil
}

// BuildFECompConsultarRequest serializes the parameters fragment.
func BuildFECompConsultarRequest(req FECompConsultarRequest) ([]byte, error) {
	return marshalValue(req.FeCompConsReq)
}

func marshalValue(value any) ([]byte, error) {
	data, err := xml.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("wsfev1: serialization error: %w", err)
	}
	return data, nil
}
