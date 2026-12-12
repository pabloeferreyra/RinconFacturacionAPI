BEGIN;

LOCK TABLE invoice IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM invoice) THEN
        RAISE EXCEPTION 'cannot roll back invoices while data exists';
    END IF;
END;
$$;

DROP TABLE invoice;
DROP FUNCTION check_invoice_authorization();

COMMIT;
