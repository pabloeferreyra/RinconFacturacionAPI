BEGIN;

LOCK TABLE mk_audit_event IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mk_audit_event) THEN
        RAISE EXCEPTION 'cannot roll back MK audit events while data exists';
    END IF;
END;
$$;

DROP TABLE mk_audit_event;
DROP FUNCTION prevent_mk_audit_event_change();
DROP FUNCTION check_mk_audit_event_references();

COMMIT;
