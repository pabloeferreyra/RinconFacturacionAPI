BEGIN;

LOCK TABLE issuance_attempt IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM issuance_attempt) THEN
        RAISE EXCEPTION 'cannot roll back issuance attempts while data exists';
    END IF;
END;
$$;

DROP TABLE issuance_attempt;

COMMIT;
