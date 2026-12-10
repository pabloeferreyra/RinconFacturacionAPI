BEGIN;

LOCK TABLE mk_usage_lease, mk_drain_evidence, worker_mk_access, worker_instance IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mk_usage_lease) OR EXISTS (SELECT 1 FROM mk_drain_evidence)
       OR EXISTS (SELECT 1 FROM worker_mk_access) OR EXISTS (SELECT 1 FROM worker_instance) THEN
        RAISE EXCEPTION 'cannot roll back worker MK access while data exists';
    END IF;
END;
$$;

DROP TABLE mk_usage_lease;
DROP TABLE mk_drain_evidence;
DROP TABLE worker_mk_access;
DROP TABLE worker_instance;
DROP FUNCTION check_drain_evidence();
DROP FUNCTION protect_mk_usage_lease();
DROP FUNCTION check_mk_lease_insert();
DROP FUNCTION protect_worker_mk_access();
DROP FUNCTION protect_worker_instance();
DROP FUNCTION prevent_worker_history_delete();

COMMIT;
