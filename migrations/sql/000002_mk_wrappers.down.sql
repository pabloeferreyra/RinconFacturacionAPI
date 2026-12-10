BEGIN;

LOCK TABLE dek_wrapper, mk_lifecycle IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM dek_wrapper) OR EXISTS (SELECT 1 FROM mk_lifecycle) THEN
        RAISE EXCEPTION 'cannot roll back MK lifecycle and wrappers while data exists';
    END IF;
END;
$$;

DROP TABLE dek_wrapper;
DROP TABLE mk_lifecycle;
DROP FUNCTION prevent_mk_destruction_with_wrappers();
DROP FUNCTION protect_dek_wrapper_history();
DROP FUNCTION check_dek_wrapper_insert();

COMMIT;
