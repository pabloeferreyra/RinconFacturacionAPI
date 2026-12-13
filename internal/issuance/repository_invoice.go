package issuance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type InvoiceRepository struct{}

func NewInvoiceRepository() *InvoiceRepository {
	return &InvoiceRepository{}
}

const invoiceSelect = `SELECT id::text, operation_id::text, attempt_id::text,
	tenant_id::text, application_id::text, fiscal_credential_id::text,
	arca_environment, issuer_cuit, pos_number, cbte_type, cbte_number, cae,
	cae_expiration_date, issue_date, total_amount::text, authorized_snapshot,
	created_at
	FROM invoice`

func scanInvoice(row rowScanner) (Invoice, error) {
	var invoice Invoice
	var environment string
	var snapshot []byte
	err := row.Scan(
		&invoice.ID, &invoice.OperationID, &invoice.AttemptID, &invoice.TenantID,
		&invoice.ApplicationID, &invoice.FiscalCredentialID, &environment,
		&invoice.IssuerCUIT, &invoice.PosNumber, &invoice.CbteType,
		&invoice.CbteNumber, &invoice.CAE, &invoice.CAEExpirationDate,
		&invoice.IssueDate, &invoice.TotalAmount, &snapshot, &invoice.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Invoice{}, ErrInvoiceNotFound
	}
	if err != nil {
		return Invoice{}, fmt.Errorf("scan invoice: %w", err)
	}
	invoice.ARCAEnvironment = ARCAEnvironment(environment)
	invoice.AuthorizedSnapshot = json.RawMessage(snapshot)
	return invoice, nil
}

func (r *InvoiceRepository) Get(ctx context.Context, tx pgx.Tx, id string) (Invoice, error) {
	return scanInvoice(tx.QueryRow(ctx, invoiceSelect+" WHERE id = $1::uuid", id))
}

func (r *InvoiceRepository) GetByOperation(ctx context.Context, tx pgx.Tx, operationID string) (Invoice, error) {
	return scanInvoice(tx.QueryRow(ctx, invoiceSelect+" WHERE operation_id = $1::uuid", operationID))
}

func (r *InvoiceRepository) GetByFiscalIdentity(ctx context.Context, tx pgx.Tx, issuerCUIT string, environment ARCAEnvironment, posNumber, cbteType int, cbteNumber int64) (Invoice, error) {
	return scanInvoice(tx.QueryRow(ctx, invoiceSelect+`
		WHERE issuer_cuit = $1 AND arca_environment = $2 AND pos_number = $3
		  AND cbte_type = $4 AND cbte_number = $5`,
		issuerCUIT, string(environment), posNumber, cbteType, cbteNumber))
}

// Create persists one authorized invoice. The caller must run it inside the
// authorization transaction: it must already hold the operation row lock and
// must have validated the processing lease, the fence and the arca_authorized
// attempt. A database trigger verifies the attempt and the operation state, and
// a deferred trigger verifies at commit that the operation became authorized.
func (r *InvoiceRepository) Create(ctx context.Context, tx pgx.Tx, invoice Invoice) error {
	_, err := tx.Exec(ctx, `INSERT INTO invoice
		(id, operation_id, attempt_id, tenant_id, application_id,
		 fiscal_credential_id, arca_environment, issuer_cuit, pos_number, cbte_type,
		 cbte_number, cae, cae_expiration_date, issue_date, total_amount,
		 authorized_snapshot)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, $6::uuid, $7, $8,
			$9, $10, $11, $12, $13, $14, $15::numeric(18,2), $16::jsonb)`,
		invoice.ID, invoice.OperationID, invoice.AttemptID, invoice.TenantID,
		invoice.ApplicationID, invoice.FiscalCredentialID,
		string(invoice.ARCAEnvironment), invoice.IssuerCUIT, invoice.PosNumber,
		invoice.CbteType, invoice.CbteNumber, invoice.CAE, invoice.CAEExpirationDate,
		invoice.IssueDate, invoice.TotalAmount, []byte(invoice.AuthorizedSnapshot),
	)
	if err != nil {
		return mapPgError(err)
	}
	return nil
}
