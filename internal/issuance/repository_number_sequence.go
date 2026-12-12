package issuance

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// NumberSequenceIdentity is the fiscal identity of a WSFEv1 comprobante
// sequence. It does not include the fiscal credential or the application.
type NumberSequenceIdentity struct {
	IssuerCUIT      string
	ARCAEnvironment ARCAEnvironment
	PosNumber       int
	CbteType        int
}

func (i NumberSequenceIdentity) validate() error {
	if !cuitPattern.MatchString(i.IssuerCUIT) {
		return ErrValidation
	}
	if err := ValidateARCAEnvironment(i.ARCAEnvironment); err != nil {
		return err
	}
	if i.PosNumber <= 0 || i.CbteType <= 0 {
		return ErrValidation
	}
	return nil
}

type NumberSequence struct {
	NumberSequenceIdentity
	LastAuthorized int64
	LastReserved   int64
	UpdatedAt      time.Time
}

// AssignNumberRequest asks for the next fiscal number of one operation.
type AssignNumberRequest struct {
	NumberSequenceIdentity
	OperationID string
}

type NumberSequenceRepository struct{}

func NewNumberSequenceRepository() *NumberSequenceRepository {
	return &NumberSequenceRepository{}
}

const numberSequenceSelect = `SELECT issuer_cuit, arca_environment, pos_number,
	cbte_type, last_authorized, last_reserved, updated_at FROM invoice_number_sequence`

func scanNumberSequence(row rowScanner) (NumberSequence, error) {
	var sequence NumberSequence
	var environment string
	err := row.Scan(&sequence.IssuerCUIT, &environment, &sequence.PosNumber,
		&sequence.CbteType, &sequence.LastAuthorized, &sequence.LastReserved, &sequence.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return NumberSequence{}, ErrNumberSequenceNotInitialized
	}
	if err != nil {
		return NumberSequence{}, fmt.Errorf("scan number sequence: %w", err)
	}
	sequence.ARCAEnvironment = ARCAEnvironment(environment)
	return sequence, nil
}

// Initialize creates the sequence with the last number that ARCA reported.
// The caller asks FECompUltimoAutorizado outside of this transaction. A missing
// sequence never starts at zero on its own.
func (r *NumberSequenceRepository) Initialize(ctx context.Context, tx pgx.Tx,
	identity NumberSequenceIdentity, lastAuthorized int64) (NumberSequence, error) {
	if err := identity.validate(); err != nil {
		return NumberSequence{}, err
	}
	if lastAuthorized < 0 {
		return NumberSequence{}, ErrValidation
	}
	sequence, err := scanNumberSequence(tx.QueryRow(ctx, `INSERT INTO invoice_number_sequence
		(issuer_cuit, arca_environment, pos_number, cbte_type, last_authorized, last_reserved)
		VALUES ($1, $2, $3, $4, $5, $5)
		RETURNING issuer_cuit, arca_environment, pos_number, cbte_type,
			last_authorized, last_reserved, updated_at`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType, lastAuthorized))
	if err != nil {
		if errors.Is(err, ErrNumberSequenceNotInitialized) {
			return NumberSequence{}, ErrConflict
		}
		return NumberSequence{}, mapPgError(err)
	}
	return sequence, nil
}

// Synchronize records the last number that ARCA reported. It only advances
// last_authorized, never last_reserved, and it is monotonic: an older ARCA
// response never moves the sequence backwards.
//
// The future WSFEv1 integration must call FECompUltimoAutorizado outside of any
// PostgreSQL transaction and then persist that observation with Synchronize
// before it enables assignment for the same fiscal scope. Synchronize and
// Assign serialize on the same sequence row, but that lock alone does not order
// an assignment against an ARCA read that is still in flight: an assignment
// committed before a newer observation stays valid, and the next assignment
// uses the new floor. The emission workflow must enforce that order.
func (r *NumberSequenceRepository) Synchronize(ctx context.Context, tx pgx.Tx,
	identity NumberSequenceIdentity, lastAuthorized int64) (NumberSequence, error) {
	if err := identity.validate(); err != nil {
		return NumberSequence{}, err
	}
	if lastAuthorized < 0 {
		return NumberSequence{}, ErrValidation
	}
	sequence, err := scanNumberSequence(tx.QueryRow(ctx, `UPDATE invoice_number_sequence
		SET last_authorized = GREATEST(last_authorized, $5),
			updated_at = clock_timestamp()
		WHERE issuer_cuit = $1 AND arca_environment = $2
		  AND pos_number = $3 AND cbte_type = $4
		RETURNING issuer_cuit, arca_environment, pos_number, cbte_type,
			last_authorized, last_reserved, updated_at`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType, lastAuthorized))
	if err != nil {
		return NumberSequence{}, mapPgError(err)
	}
	return sequence, nil
}

// CheckAvailability verifies that the sequence exists and that no unresolved
// numbered operation holds the scope. It does not reserve anything.
func (r *NumberSequenceRepository) CheckAvailability(ctx context.Context, tx pgx.Tx,
	identity NumberSequenceIdentity) error {
	if err := identity.validate(); err != nil {
		return err
	}
	if _, err := scanNumberSequence(tx.QueryRow(ctx,
		numberSequenceSelect+` WHERE issuer_cuit = $1 AND arca_environment = $2
			AND pos_number = $3 AND cbte_type = $4`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType)); err != nil {
		return err
	}
	return r.checkUnresolved(ctx, tx, identity)
}

func (r *NumberSequenceRepository) checkUnresolved(ctx context.Context, tx pgx.Tx,
	identity NumberSequenceIdentity) error {
	var blocked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM invoice_operation
		WHERE issuer_cuit = $1 AND arca_environment = $2
		  AND pos_number = $3 AND cbte_type = $4
		  AND cbte_number IS NOT NULL
		  AND state IN ('pending', 'processing', 'uncertain'))`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType).Scan(&blocked)
	if err != nil {
		return fmt.Errorf("check unresolved operation: %w", err)
	}
	if blocked {
		return ErrNumberSequenceBlocked
	}
	return nil
}

// Assign reserves the next number of the scope for an operation. It locks the
// sequence row, refuses the scope while an unresolved numbered operation
// exists, and then persists the number. The caller supplies the transaction so
// that the lease and the number commit together.
//
// Only operations in a pre-result state of a new issuance are eligible. The
// lease flow calls Assign after MarkProcessing, so processing is valid here;
// uncertain, authorized and rejected are not. A number that is already assigned
// or a fiscal scope that differs from the request returns ErrConflict.
func (r *NumberSequenceRepository) Assign(ctx context.Context, tx pgx.Tx,
	request AssignNumberRequest) (int64, error) {
	if err := request.NumberSequenceIdentity.validate(); err != nil {
		return 0, err
	}
	if !validUUID(request.OperationID) {
		return 0, ErrValidation
	}

	var lastReserved, lastAuthorized int64
	err := tx.QueryRow(ctx, `SELECT last_reserved, last_authorized FROM invoice_number_sequence
		WHERE issuer_cuit = $1 AND arca_environment = $2
		  AND pos_number = $3 AND cbte_type = $4
		FOR UPDATE`,
		request.IssuerCUIT, string(request.ARCAEnvironment),
		request.PosNumber, request.CbteType).Scan(&lastReserved, &lastAuthorized)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNumberSequenceNotInitialized
	}
	if err != nil {
		return 0, fmt.Errorf("lock number sequence: %w", err)
	}

	if err := r.checkUnresolved(ctx, tx, request.NumberSequenceIdentity); err != nil {
		return 0, err
	}

	number, reused, err := r.reusableNumber(ctx, tx, request.NumberSequenceIdentity, lastAuthorized)
	if err != nil {
		return 0, err
	}
	if !reused {
		next := lastReserved
		if lastAuthorized > next {
			next = lastAuthorized
		}
		if next == math.MaxInt64 {
			return 0, ErrValidation
		}
		number = next + 1
	}

	tag, err := tx.Exec(ctx, `UPDATE invoice_operation
		SET cbte_number = $1, updated_at = clock_timestamp()
		WHERE id = $2::uuid AND issuer_cuit = $3 AND arca_environment = $4
		  AND pos_number = $5 AND cbte_type = $6 AND cbte_number IS NULL
		  AND state IN ('pending', 'processing')`,
		number, request.OperationID, request.IssuerCUIT,
		string(request.ARCAEnvironment), request.PosNumber, request.CbteType)
	if err != nil {
		return 0, mapPgError(err)
	}
	if tag.RowsAffected() != 1 {
		return 0, ErrConflict
	}

	if !reused {
		if _, err := tx.Exec(ctx, `UPDATE invoice_number_sequence
			SET last_reserved = $5, updated_at = clock_timestamp()
			WHERE issuer_cuit = $1 AND arca_environment = $2
			  AND pos_number = $3 AND cbte_type = $4`,
			request.IssuerCUIT, string(request.ARCAEnvironment),
			request.PosNumber, request.CbteType, number); err != nil {
			return 0, mapPgError(err)
		}
	}
	return number, nil
}

// reusableNumber returns the smallest rejected number above the last number that
// ARCA authorized and that no unresolved or consumed operation holds. A number
// at or below the ARCA floor is never reusable, even when a rejected row still
// keeps it. Rejected history is kept, so reusing a number never overwrites its
// previous attempt.
func (r *NumberSequenceRepository) reusableNumber(ctx context.Context, tx pgx.Tx,
	identity NumberSequenceIdentity, lastAuthorized int64) (int64, bool, error) {
	var number *int64
	err := tx.QueryRow(ctx, `SELECT MIN(o.cbte_number)
		FROM invoice_operation o
		WHERE o.issuer_cuit = $1 AND o.arca_environment = $2
		  AND o.pos_number = $3 AND o.cbte_type = $4
		  AND o.state = 'rejected' AND o.cbte_number IS NOT NULL
		  AND o.cbte_number > $5
		  AND NOT EXISTS (
			SELECT 1 FROM invoice_operation active
			WHERE active.issuer_cuit = o.issuer_cuit
			  AND active.arca_environment = o.arca_environment
			  AND active.pos_number = o.pos_number
			  AND active.cbte_type = o.cbte_type
			  AND active.cbte_number = o.cbte_number
			  AND active.state <> 'rejected')`,
		identity.IssuerCUIT, string(identity.ARCAEnvironment),
		identity.PosNumber, identity.CbteType, lastAuthorized).Scan(&number)
	if err != nil {
		return 0, false, fmt.Errorf("find reusable number: %w", err)
	}
	if number == nil {
		return 0, false, nil
	}
	return *number, true, nil
}
