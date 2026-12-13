BEGIN;

-- The authorization validation must follow the global lock order
-- invoice_operation -> issuance_attempt. The invoice is inserted while the
-- operation is still processing, so the trigger accepts that state and the
-- deferred trigger below requires the committed operation to be authorized.
CREATE OR REPLACE FUNCTION check_invoice_authorization() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    operation_state text;
    operation_number bigint;
    operation_cuit text;
    attempt_status text;
BEGIN
    SELECT state, cbte_number, issuer_cuit INTO operation_state, operation_number, operation_cuit
    FROM invoice_operation
    WHERE id = NEW.operation_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'invoice operation does not exist' USING ERRCODE = '23503';
    END IF;

    IF operation_state NOT IN ('processing', 'authorized') THEN
        RAISE EXCEPTION 'invoice requires a processing or authorized operation' USING ERRCODE = '23514';
    END IF;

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

    IF operation_number IS NOT NULL AND operation_number <> NEW.cbte_number THEN
        RAISE EXCEPTION 'invoice number does not match the operation' USING ERRCODE = '23514';
    END IF;

    IF operation_cuit IS NOT NULL AND operation_cuit <> NEW.issuer_cuit THEN
        RAISE EXCEPTION 'invoice issuer does not match the operation' USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

-- The operation must be authorized when the transaction commits. This keeps
-- the database guarantee without locking the attempt before the operation.
CREATE OR REPLACE FUNCTION check_invoice_authorization_committed() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    operation_state text;
BEGIN
    SELECT state INTO operation_state
    FROM invoice_operation
    WHERE id = NEW.operation_id;

    IF NOT FOUND OR operation_state <> 'authorized' THEN
        RAISE EXCEPTION 'invoice requires an authorized operation' USING ERRCODE = '23514';
    END IF;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER invoice_authorization_commit_check
    AFTER INSERT ON invoice
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_invoice_authorization_committed();

-- The approval of one invoice ends one processing lease. The existing audit
-- catalog has no fiscal authorization event, so this minimal new type records
-- it with the exact lease, worker and MK involved.
DO $$
DECLARE
    constraint_name text;
    constraint_def text;
BEGIN
    SELECT conname, pg_get_constraintdef(oid)
      INTO constraint_name, constraint_def
      FROM pg_constraint
     WHERE conrelid = 'mk_audit_event'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%event_type%'
       AND pg_get_constraintdef(oid) NOT LIKE '%result%';

    IF constraint_name IS NULL THEN
        RAISE EXCEPTION 'mk_audit_event event type constraint not found';
    END IF;

    EXECUTE format('ALTER TABLE mk_audit_event DROP CONSTRAINT %I', constraint_name);
    constraint_def := replace(constraint_def,
        '''worker_termination_evidence''',
        '''worker_termination_evidence'', ''invoice_authorized''');
    EXECUTE 'ALTER TABLE mk_audit_event ADD CONSTRAINT mk_audit_event_event_type_check '
        || constraint_def;
END;
$$;

DO $$
DECLARE
    constraint_name text;
    constraint_def text;
BEGIN
    SELECT conname, pg_get_constraintdef(oid)
      INTO constraint_name, constraint_def
      FROM pg_constraint
     WHERE conrelid = 'mk_audit_event'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%lease_manually_resolved%'
       AND pg_get_constraintdef(oid) LIKE '%result%';

    IF constraint_name IS NULL THEN
        RAISE EXCEPTION 'mk_audit_event success target constraint not found';
    END IF;

    EXECUTE format('ALTER TABLE mk_audit_event DROP CONSTRAINT %I', constraint_name);
    constraint_def := replace(constraint_def,
        '''lease_manually_resolved''',
        '''lease_manually_resolved'', ''invoice_authorized''');
    EXECUTE 'ALTER TABLE mk_audit_event ADD CONSTRAINT mk_audit_event_success_target_check '
        || constraint_def;
END;
$$;

COMMIT;
