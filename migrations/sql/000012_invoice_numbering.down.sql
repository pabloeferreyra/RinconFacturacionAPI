BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM invoice_number_sequence) THEN
        RAISE EXCEPTION 'cannot rollback: invoice number sequences exist'
            USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM invoice_operation WHERE cbte_number IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot rollback: invoice operations have assigned numbers'
            USING ERRCODE = '23514';
    END IF;
END;
$$;

DROP TRIGGER invoice_operation_number_immutable ON invoice_operation;
DROP FUNCTION protect_invoice_operation_number();

DROP INDEX invoice_operation_rejected_number_idx;
DROP INDEX invoice_operation_number_state_idx;
DROP INDEX invoice_operation_cbte_number_idx;

DROP TABLE invoice_number_sequence;

ALTER TABLE invoice_operation DROP COLUMN cbte_number;

DROP TRIGGER invoice_operation_issuer ON invoice_operation;
DROP FUNCTION set_invoice_operation_issuer();

ALTER TABLE invoice_operation DROP COLUMN issuer_cuit;

CREATE OR REPLACE FUNCTION check_invoice_authorization() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    attempt_status text;
    operation_state text;
BEGIN
    SELECT status INTO attempt_status
    FROM issuance_attempt
    WHERE id = NEW.attempt_id AND operation_id = NEW.operation_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'invoice attempt does not belong to operation' USING ERRCODE = '23503';
    END IF;

    IF attempt_status <> 'arca_authorized' THEN
        RAISE EXCEPTION 'invoice requires an ARCA-authorized attempt' USING ERRCODE = '23514';
    END IF;

    SELECT state INTO operation_state
    FROM invoice_operation
    WHERE id = NEW.operation_id
    FOR SHARE;

    IF operation_state <> 'authorized' THEN
        RAISE EXCEPTION 'invoice requires an authorized operation' USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

COMMIT;
