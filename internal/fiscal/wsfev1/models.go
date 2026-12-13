package wsfev1

import "encoding/xml"

// FeCabReq is the header of a FECAESolicitar request.
type FeCabReq struct {
	XMLName  xml.Name `xml:"FeCabReq"`
	CantReg  int      `xml:"CantReg"`
	PtoVta   int      `xml:"PtoVta"`
	CbteTipo int      `xml:"CbteTipo"`
}

// AlicIva is one VAT aliquot line.
type AlicIva struct {
	XMLName xml.Name `xml:"AlicIva"`
	Id      int      `xml:"Id"`
	BaseImp string   `xml:"BaseImp"`
	Importe string   `xml:"Importe"`
}

// Tributo is one tax line.
type Tributo struct {
	XMLName xml.Name `xml:"Tributo"`
	Id      int      `xml:"Id"`
	Desc    string   `xml:"Desc"`
	BaseImp string   `xml:"BaseImp"`
	Alic    string   `xml:"Alic"`
	Importe string   `xml:"Importe"`
}

// CbteAsoc is one associated invoice.
type CbteAsoc struct {
	XMLName xml.Name `xml:"CbteAsoc"`
	Tipo    int      `xml:"Tipo"`
	PtoVta  int      `xml:"PtoVta"`
	Nro     int64    `xml:"Nro"`
	Cuit    *int64   `xml:"Cuit,omitempty"`
	CbteFch string   `xml:"CbteFch,omitempty"`
}

// Opcional is one optional WSFEv1 field.
type Opcional struct {
	XMLName xml.Name `xml:"Opcional"`
	Id      string   `xml:"Id"`
	Valor   string   `xml:"Valor"`
}

// PeriodoAsoc is an associated period.
type PeriodoAsoc struct {
	XMLName  xml.Name `xml:"PeriodoAsoc"`
	FchDesde string   `xml:"FchDesde"`
	FchHasta string   `xml:"FchHasta"`
}

// FECAEDetRequest is one invoice detail.
type FECAEDetRequest struct {
	XMLName                xml.Name     `xml:"FECAEDetRequest" json:"-"`
	Concepto               int          `xml:"Concepto" json:"concepto"`
	DocTipo                int          `xml:"DocTipo" json:"doc_tipo"`
	DocNro                 int64        `xml:"DocNro" json:"doc_nro"`
	CbteDesde              int64        `xml:"CbteDesde" json:"-"`
	CbteHasta              int64        `xml:"CbteHasta" json:"-"`
	CbteFch                string       `xml:"CbteFch" json:"-"`
	ImpTotal               string       `xml:"ImpTotal" json:"imp_total"`
	ImpTotConc             string       `xml:"ImpTotConc" json:"imp_tot_conc"`
	ImpNeto                string       `xml:"ImpNeto" json:"imp_neto"`
	ImpOpEx                string       `xml:"ImpOpEx" json:"imp_op_ex"`
	ImpIVA                 string       `xml:"ImpIVA" json:"imp_iva"`
	ImpTrib                string       `xml:"ImpTrib" json:"imp_trib"`
	FchServDesde           string       `xml:"FchServDesde,omitempty" json:"fch_serv_desde"`
	FchServHasta           string       `xml:"FchServHasta,omitempty" json:"fch_serv_hasta"`
	FchVtoPago             string       `xml:"FchVtoPago,omitempty" json:"fch_vto_pago"`
	MonId                  string       `xml:"MonId" json:"mon_id"`
	MonCotiz               string       `xml:"MonCotiz" json:"mon_cotiz"`
	CondicionIVAReceptorId int          `xml:"CondicionIVAReceptorId,omitempty" json:"condicion_iva_receptor_id"`
	CanMisMonExt           string       `xml:"CanMisMonExt,omitempty" json:"-"`
	Iva                    []AlicIva    `xml:"Iva>AlicIva,omitempty" json:"iva"`
	Tributos               []Tributo    `xml:"Tributos>Tributo,omitempty" json:"tributos"`
	CbtesAsoc              []CbteAsoc   `xml:"CbtesAsoc>CbteAsoc,omitempty" json:"cbtes_asoc"`
	Opcionales             []Opcional   `xml:"Opcionales>Opcional,omitempty" json:"opcionales"`
	PeriodoAsoc            *PeriodoAsoc `xml:"PeriodoAsoc,omitempty" json:"periodo_asoc"`
}

// MarshalXML ensures optional slices are omitted without empty containers.
func (d FECAEDetRequest) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Name = xml.Name{Local: "FECAEDetRequest"}
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	encodeElem := func(tag string, value any) error {
		return e.EncodeElement(value, xml.StartElement{Name: xml.Name{Local: tag}})
	}
	if err := encodeElem("Concepto", d.Concepto); err != nil {
		return err
	}
	if err := encodeElem("DocTipo", d.DocTipo); err != nil {
		return err
	}
	if err := encodeElem("DocNro", d.DocNro); err != nil {
		return err
	}
	if err := encodeElem("CbteDesde", d.CbteDesde); err != nil {
		return err
	}
	if err := encodeElem("CbteHasta", d.CbteHasta); err != nil {
		return err
	}
	if err := encodeElem("CbteFch", d.CbteFch); err != nil {
		return err
	}
	if err := encodeElem("ImpTotal", d.ImpTotal); err != nil {
		return err
	}
	if err := encodeElem("ImpTotConc", d.ImpTotConc); err != nil {
		return err
	}
	if err := encodeElem("ImpNeto", d.ImpNeto); err != nil {
		return err
	}
	if err := encodeElem("ImpOpEx", d.ImpOpEx); err != nil {
		return err
	}
	if err := encodeElem("ImpIVA", d.ImpIVA); err != nil {
		return err
	}
	if err := encodeElem("ImpTrib", d.ImpTrib); err != nil {
		return err
	}
	if d.FchServDesde != "" {
		if err := encodeElem("FchServDesde", d.FchServDesde); err != nil {
			return err
		}
	}
	if d.FchServHasta != "" {
		if err := encodeElem("FchServHasta", d.FchServHasta); err != nil {
			return err
		}
	}
	if d.FchVtoPago != "" {
		if err := encodeElem("FchVtoPago", d.FchVtoPago); err != nil {
			return err
		}
	}
	if err := encodeElem("MonId", d.MonId); err != nil {
		return err
	}
	if err := encodeElem("MonCotiz", d.MonCotiz); err != nil {
		return err
	}
	if d.CondicionIVAReceptorId != 0 {
		if err := encodeElem("CondicionIVAReceptorId", d.CondicionIVAReceptorId); err != nil {
			return err
		}
	}
	if d.CanMisMonExt != "" {
		if err := encodeElem("CanMisMonExt", d.CanMisMonExt); err != nil {
			return err
		}
	}
	if len(d.Iva) > 0 {
		if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "Iva"}}); err != nil {
			return err
		}
		for _, item := range d.Iva {
			if err := e.EncodeElement(item, xml.StartElement{Name: xml.Name{Local: "AlicIva"}}); err != nil {
				return err
			}
		}
		if err := e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "Iva"}}); err != nil {
			return err
		}
	}
	if len(d.Tributos) > 0 {
		if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "Tributos"}}); err != nil {
			return err
		}
		for _, item := range d.Tributos {
			if err := e.EncodeElement(item, xml.StartElement{Name: xml.Name{Local: "Tributo"}}); err != nil {
				return err
			}
		}
		if err := e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "Tributos"}}); err != nil {
			return err
		}
	}
	if len(d.CbtesAsoc) > 0 {
		if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "CbtesAsoc"}}); err != nil {
			return err
		}
		for _, item := range d.CbtesAsoc {
			if err := e.EncodeElement(item, xml.StartElement{Name: xml.Name{Local: "CbteAsoc"}}); err != nil {
				return err
			}
		}
		if err := e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "CbtesAsoc"}}); err != nil {
			return err
		}
	}
	if len(d.Opcionales) > 0 {
		if err := e.EncodeToken(xml.StartElement{Name: xml.Name{Local: "Opcionales"}}); err != nil {
			return err
		}
		for _, item := range d.Opcionales {
			if err := e.EncodeElement(item, xml.StartElement{Name: xml.Name{Local: "Opcional"}}); err != nil {
				return err
			}
		}
		if err := e.EncodeToken(xml.EndElement{Name: xml.Name{Local: "Opcionales"}}); err != nil {
			return err
		}
	}
	if d.PeriodoAsoc != nil {
		if err := e.EncodeElement(*d.PeriodoAsoc, xml.StartElement{Name: xml.Name{Local: "PeriodoAsoc"}}); err != nil {
			return err
		}
	}
	return e.EncodeToken(xml.EndElement{Name: start.Name})
}

// FeCAEReq is the request body of FECAESolicitar.
type FeCAEReq struct {
	XMLName  xml.Name          `xml:"FeCAEReq"`
	FeCabReq FeCabReq          `xml:"FeCabReq"`
	FeDetReq []FECAEDetRequest `xml:"FeDetReq>FECAEDetRequest"`
}

// FECAESolicitarRequest is the typed request.
type FECAESolicitarRequest struct {
	FeCAEReq FeCAEReq
}

// FECompUltimoAutorizadoRequest is the typed request.
type FECompUltimoAutorizadoRequest struct {
	PtoVta   int
	CbteTipo int
}

// FeCompConsReq is the request body of FECompConsultar.
type FeCompConsReq struct {
	XMLName  xml.Name `xml:"FeCompConsReq"`
	CbteTipo int      `xml:"CbteTipo"`
	CbteNro  int64    `xml:"CbteNro"`
	PtoVta   int      `xml:"PtoVta"`
}

// FECompConsultarRequest is the typed request.
type FECompConsultarRequest struct {
	FeCompConsReq FeCompConsReq
}

// Common response structures.

// Err is one WSFEv1 error.
type Err struct {
	XMLName xml.Name `xml:"Err"`
	Code    int      `xml:"Code"`
	Msg     string   `xml:"Msg"`
}

// Evt is one WSFEv1 event.
type Evt struct {
	XMLName xml.Name `xml:"Evt"`
	Code    int      `xml:"Code"`
	Msg     string   `xml:"Msg"`
}

// Obs is one observation.
type Obs struct {
	XMLName xml.Name `xml:"Obs"`
	Code    int      `xml:"Code"`
	Msg     string   `xml:"Msg"`
}

// FeCabResp is the response header of FECAESolicitar.
type FeCabResp struct {
	XMLName    xml.Name `xml:"FeCabResp"`
	Cuit       int64    `xml:"Cuit"`
	PtoVta     int      `xml:"PtoVta"`
	CbteTipo   int      `xml:"CbteTipo"`
	FchProceso string   `xml:"FchProceso"`
	CantReg    int      `xml:"CantReg"`
	Resultado  string   `xml:"Resultado"`
	Reproceso  string   `xml:"Reproceso"`
}

// FECAEDetResponse is one invoice result.
type FECAEDetResponse struct {
	XMLName         xml.Name `xml:"FECAEDetResponse"`
	Concepto        int      `xml:"Concepto"`
	DocTipo         int      `xml:"DocTipo"`
	DocNro          int64    `xml:"DocNro"`
	CbteDesde       int64    `xml:"CbteDesde"`
	CbteHasta       int64    `xml:"CbteHasta"`
	CbteFch         string   `xml:"CbteFch"`
	Resultado       string   `xml:"Resultado"`
	CodAutorizacion string   `xml:"CodAutorizacion"`
	EmisionTipo     string   `xml:"EmisionTipo"`
	FchVto          string   `xml:"FchVto"`
	FchProceso      string   `xml:"FchProceso"`
	Observaciones   []Obs    `xml:"Observaciones>Obs"`
}

// FECAESolicitarResult is the FECAESolicitar result.
type FECAESolicitarResult struct {
	XMLName   xml.Name           `xml:"FECAESolicitarResult"`
	FeCabResp FeCabResp          `xml:"FeCabResp"`
	FeDetResp []FECAEDetResponse `xml:"FeDetResp>FECAEDetResponse"`
	Errors    []Err              `xml:"Errors>Err"`
	Events    []Evt              `xml:"Events>Evt"`
}

// FECAESolicitarResponse is the parsed response.
type FECAESolicitarResponse struct {
	XMLName xml.Name             `xml:"FECAESolicitarResponse"`
	Result  FECAESolicitarResult `xml:"FECAESolicitarResult"`
}

// FECompUltimoAutorizadoResult is the result.
type FECompUltimoAutorizadoResult struct {
	XMLName  xml.Name `xml:"FECompUltimoAutorizadoResult"`
	PtoVta   int      `xml:"PtoVta"`
	CbteTipo int      `xml:"CbteTipo"`
	CbteNro  int64    `xml:"CbteNro"`
	Errors   []Err    `xml:"Errors>Err"`
	Events   []Evt    `xml:"Events>Evt"`
}

// FECompUltimoAutorizadoResponse is the parsed response.
type FECompUltimoAutorizadoResponse struct {
	XMLName xml.Name                     `xml:"FECompUltimoAutorizadoResponse"`
	Result  FECompUltimoAutorizadoResult `xml:"FECompUltimoAutorizadoResult"`
}

// FECompConsulta contains the consulted invoice data.
type FECompConsulta struct {
	XMLName                xml.Name   `xml:"ResultGet"`
	Concepto               int        `xml:"Concepto"`
	DocTipo                int        `xml:"DocTipo"`
	DocNro                 int64      `xml:"DocNro"`
	CbteDesde              int64      `xml:"CbteDesde"`
	CbteHasta              int64      `xml:"CbteHasta"`
	CbteFch                string     `xml:"CbteFch"`
	ImpTotal               string     `xml:"ImpTotal"`
	ImpTotConc             string     `xml:"ImpTotConc"`
	ImpNeto                string     `xml:"ImpNeto"`
	ImpOpEx                string     `xml:"ImpOpEx"`
	ImpIVA                 string     `xml:"ImpIVA"`
	ImpTrib                string     `xml:"ImpTrib"`
	FchServDesde           string     `xml:"FchServDesde"`
	FchServHasta           string     `xml:"FchServHasta"`
	FchVtoPago             string     `xml:"FchVtoPago"`
	MonId                  string     `xml:"MonId"`
	MonCotiz               string     `xml:"MonCotiz"`
	CondicionIVAReceptorId int        `xml:"CondicionIVAReceptorId"`
	Resultado              string     `xml:"Resultado"`
	CodAutorizacion        string     `xml:"CodAutorizacion"`
	EmisionTipo            string     `xml:"EmisionTipo"`
	FchVto                 string     `xml:"FchVto"`
	FchProceso             string     `xml:"FchProceso"`
	Observaciones          []Obs      `xml:"Observaciones>Obs"`
	PtoVta                 int        `xml:"PtoVta"`
	CbteTipo               int        `xml:"CbteTipo"`
	Iva                    []AlicIva  `xml:"Iva>AlicIva"`
	Tributos               []Tributo  `xml:"Tributos>Tributo"`
	CbtesAsoc              []CbteAsoc `xml:"CbtesAsoc>CbteAsoc"`
}

// FECompConsultarResult is the result.
type FECompConsultarResult struct {
	XMLName   xml.Name        `xml:"FECompConsultarResult"`
	ResultGet *FECompConsulta `xml:"ResultGet"`
	Errors    []Err           `xml:"Errors>Err"`
	Events    []Evt           `xml:"Events>Evt"`
}

// FECompConsultarResponse is the parsed response.
type FECompConsultarResponse struct {
	XMLName xml.Name              `xml:"FECompConsultarResponse"`
	Result  FECompConsultarResult `xml:"FECompConsultarResult"`
}
