BEGIN;

LOCK TABLE invoice_operation IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM invoice_operation) THEN
        RAISE EXCEPTION 'cannot roll back invoice operations while data exists';
    END IF;
END;
$$;

DROP TABLE invoice_operation;

COMMIT;
