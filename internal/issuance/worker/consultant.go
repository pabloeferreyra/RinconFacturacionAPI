package worker

import (
	"context"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1"
	wsfev1soap "github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

type FeCompConsultant struct {
	Soap *wsfev1soap.Client
}

func (c *FeCompConsultant) Consult(ctx context.Context, environment issuance.ARCAEnvironment, posNumber, cbteType int, cbteNumber int64, auth wsfev1soap.Auth, issuerCUIT, issueDate string) (issuance.FECompConsultarDecision, error) {
	reqConsult := wsfev1.FECompConsultarRequest{
		FeCompConsReq: wsfev1.FeCompConsReq{
			CbteTipo: cbteType,
			CbteNro:  cbteNumber,
			PtoVta:   posNumber,
		},
	}
	params, err := wsfev1.BuildFECompConsultarRequest(reqConsult)
	if err != nil {
		return issuance.FECompConsultarDecision{}, err
	}
	responseBytes, err := c.Soap.Call(ctx, environment, "FECompConsultar", params, auth)
	if err != nil {
		return issuance.FECompConsultarDecision{}, err
	}
	response, err := wsfev1.ParseFECompConsultarResponse(responseBytes)
	if err != nil {
		return issuance.FECompConsultarDecision{}, err
	}
	decision := wsfev1.InterpretFECompConsultarResponse(response, wsfev1.FECompConsultarExpected{
		IssuerCUIT: issuerCUIT,
		PosNumber:  posNumber,
		CbteType:   cbteType,
		CbteNumber: cbteNumber,
		IssueDate:  issueDate,
	})
	return issuance.FECompConsultarDecision{
		Authorized:        decision.Authorized,
		Uncertain:         decision.Uncertain,
		NotFound:          decision.NotFound,
		Reason:            decision.Reason,
		CAE:               decision.CAE,
		CAEExpirationDate: decision.CAEExpirationDate,
		ImpTotal:          decision.ImpTotal,
	}, nil
}
