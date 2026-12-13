package wsfev1

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var errMalformed = errors.New("wsfev1: malformed response")

// ParseFECAESolicitarResponse parses and validates the response.
func ParseFECAESolicitarResponse(data []byte) (FECAESolicitarResponse, error) {
	var response FECAESolicitarResponse
	if err := parseResponse(data, "FECAESolicitarResponse", allowedFECAESolicitar, arrayItemsFECAESolicitar, []string{"FECAESolicitarResult", "FeCabResp"}, &response); err != nil {
		return FECAESolicitarResponse{}, err
	}
	return response, nil
}

// ParseFECompUltimoAutorizadoResponse parses and validates the response.
func ParseFECompUltimoAutorizadoResponse(data []byte) (FECompUltimoAutorizadoResponse, error) {
	var response FECompUltimoAutorizadoResponse
	if err := parseResponse(data, "FECompUltimoAutorizadoResponse", allowedFECompUltimo, arrayItemsFECompUltimo, []string{"FECompUltimoAutorizadoResult"}, &response); err != nil {
		return FECompUltimoAutorizadoResponse{}, err
	}
	return response, nil
}

// ParseFECompConsultarResponse parses and validates the response.
func ParseFECompConsultarResponse(data []byte) (FECompConsultarResponse, error) {
	var response FECompConsultarResponse
	if err := parseResponse(data, "FECompConsultarResponse", allowedFECompConsultar, arrayItemsFECompConsultar, []string{"FECompConsultarResult"}, &response); err != nil {
		return FECompConsultarResponse{}, err
	}
	return response, nil
}

func parseResponse(data []byte, rootName string, allowed map[string]bool, arrayItems map[string]bool, required []string, target any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("%w: empty document", errMalformed)
	}
	if err := validateStructure(data, rootName, allowed, arrayItems, required); err != nil {
		return err
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("%w: %v", errMalformed, err)
	}
	// Ensure there is no trailing content.
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return fmt.Errorf("%w: trailing content", errMalformed)
	} else if err != io.EOF {
		return fmt.Errorf("%w: %v", errMalformed, err)
	}
	return nil
}

func validateStructure(data []byte, rootName string, allowed map[string]bool, arrayItems map[string]bool, required []string) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true

	root, err := nextStart(decoder)
	if err != nil {
		return fmt.Errorf("%w: %v", errMalformed, err)
	}
	if root.Name.Local != rootName {
		return fmt.Errorf("%w: unexpected root %s", errMalformed, root.Name.Local)
	}
	if root.Name.Space != "" && root.Name.Space != bizNamespace {
		return fmt.Errorf("%w: unexpected namespace", errMalformed)
	}

	counts := make(map[string]int)
	instances := make(map[string]int)
	seen := make(map[string]bool)
	var stack []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", errMalformed, err)
		}
		switch element := token.(type) {
		case xml.StartElement:
			name := element.Name.Local
			if !allowed[name] {
				return fmt.Errorf("%w: unknown element %s", errMalformed, name)
			}
			seen[name] = true
			parent := strings.Join(stack, "/")
			isArrayItem := arrayItems[name]
			key := parent + "|" + name
			counts[key]++
			if !isArrayItem && counts[key] > 1 {
				return fmt.Errorf("%w: duplicate element %s", errMalformed, name)
			}
			component := name
			if isArrayItem {
				instanceKey := parent + "|" + name
				instances[instanceKey]++
				component = name + "#" + strconv.Itoa(instances[instanceKey])
			}
			stack = append(stack, component)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	for _, name := range required {
		if !seen[name] {
			return fmt.Errorf("%w: missing required element %s", errMalformed, name)
		}
	}
	return nil
}

// nextStart is defined in soap package too; duplicate locally.
func nextStart(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			return element, nil
		case xml.CharData:
			if len(bytes.TrimSpace(element)) != 0 {
				return xml.StartElement{}, errors.New("unexpected text")
			}
		case xml.EndElement:
			return xml.StartElement{}, errors.New("unexpected end element")
		}
	}
}

const bizNamespace = "http://ar.gov.afip.dif.FEV1/"

var allowedFECAESolicitar = map[string]bool{
	"FECAESolicitarResponse": true,
	"FECAESolicitarResult":   true,
	"FeCabResp":              true,
	"FeDetResp":              true,
	"FECAEDetResponse":       true,
	"Errors":                 true,
	"Err":                    true,
	"Events":                 true,
	"Evt":                    true,
	"Observaciones":          true,
	"Obs":                    true,
	"Cuit":                   true,
	"PtoVta":                 true,
	"CbteTipo":               true,
	"FchProceso":             true,
	"CantReg":                true,
	"Resultado":              true,
	"Reproceso":              true,
	"Concepto":               true,
	"DocTipo":                true,
	"DocNro":                 true,
	"CbteDesde":              true,
	"CbteHasta":              true,
	"CbteFch":                true,
	"CodAutorizacion":        true,
	"EmisionTipo":            true,
	"FchVto":                 true,
	"Code":                   true,
	"Msg":                    true,
}

var arrayItemsFECAESolicitar = map[string]bool{
	"FECAEDetResponse": true,
	"Err":              true,
	"Evt":              true,
	"Obs":              true,
}

var allowedFECompUltimo = map[string]bool{
	"FECompUltimoAutorizadoResponse": true,
	"FECompUltimoAutorizadoResult":   true,
	"PtoVta":                         true,
	"CbteTipo":                       true,
	"CbteNro":                        true,
	"Errors":                         true,
	"Err":                            true,
	"Events":                         true,
	"Evt":                            true,
	"Code":                           true,
	"Msg":                            true,
}

var arrayItemsFECompUltimo = map[string]bool{
	"Err": true,
	"Evt": true,
}

var allowedFECompConsultar = map[string]bool{
	"FECompConsultarResponse": true,
	"FECompConsultarResult":   true,
	"ResultGet":               true,
	"Errors":                  true,
	"Err":                     true,
	"Events":                  true,
	"Evt":                     true,
	"Observaciones":           true,
	"Obs":                     true,
	"Concepto":                true,
	"DocTipo":                 true,
	"DocNro":                  true,
	"CbteDesde":               true,
	"CbteHasta":               true,
	"CbteFch":                 true,
	"ImpTotal":                true,
	"ImpTotConc":              true,
	"ImpNeto":                 true,
	"ImpOpEx":                 true,
	"ImpIVA":                  true,
	"ImpTrib":                 true,
	"FchServDesde":            true,
	"FchServHasta":            true,
	"FchVtoPago":              true,
	"MonId":                   true,
	"MonCotiz":                true,
	"CondicionIVAReceptorId":  true,
	"Resultado":               true,
	"CodAutorizacion":         true,
	"EmisionTipo":             true,
	"FchVto":                  true,
	"FchProceso":              true,
	"PtoVta":                  true,
	"CbteTipo":                true,
	"Iva":                     true,
	"AlicIva":                 true,
	"Id":                      true,
	"BaseImp":                 true,
	"Importe":                 true,
	"Alic":                    true,
	"Tributos":                true,
	"Tributo":                 true,
	"Desc":                    true,
	"CbtesAsoc":               true,
	"CbteAsoc":                true,
	"Tipo":                    true,
	"Nro":                     true,
	"Cuit":                    true,
	"Code":                    true,
	"Msg":                     true,
}

var arrayItemsFECompConsultar = map[string]bool{
	"Err":      true,
	"Evt":      true,
	"Obs":      true,
	"AlicIva":  true,
	"Tributo":  true,
	"CbteAsoc": true,
}

// Ensure strings import used.
var _ = strings.TrimSpace
