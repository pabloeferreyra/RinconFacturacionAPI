BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM mk_audit_event WHERE event_type = 'invoice_authorized') THEN
        RAISE EXCEPTION 'cannot roll back invoice authorization while authorization audit events exist';
    END IF;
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
       AND pg_get_constraintdef(oid) LIKE '%invoice_authorized%'
       AND pg_get_constraintdef(oid) LIKE '%result%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE mk_audit_event DROP CONSTRAINT %I', constraint_name);
        constraint_def := replace(constraint_def, ''', ''invoice_authorized''::text', '');
        EXECUTE 'ALTER TABLE mk_audit_event ADD CONSTRAINT mk_audit_event_success_target_check '
            || constraint_def;
    END IF;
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
       AND pg_get_constraintdef(oid) LIKE '%invoice_authorized%'
       AND pg_get_constraintdef(oid) LIKE '%event_type%'
       AND pg_get_constraintdef(oid) NOT LIKE '%result%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE mk_audit_event DROP CONSTRAINT %I', constraint_name);
        constraint_def := replace(constraint_def, ''', ''invoice_authorized''::text', '');
        EXECUTE 'ALTER TABLE mk_audit_event ADD CONSTRAINT mk_audit_event_event_type_check '
            || constraint_def;
    END IF;
END;
$$;

DROP TRIGGER IF EXISTS invoice_authorization_commit_check ON invoice;
DROP FUNCTION IF EXISTS check_invoice_authorization_committed();

-- Restore the previous validation: attempt first, authorized operation only.
CREATE OR REPLACE FUNCTION check_invoice_authorization() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    attempt_status text;
    operation_state text;
    operation_number bigint;
    operation_cuit text;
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

    SELECT state, cbte_number, issuer_cuit INTO operation_state, operation_number, operation_cuit
    FROM invoice_operation
    WHERE id = NEW.operation_id
    FOR SHARE;

    IF operation_state <> 'authorized' THEN
        RAISE EXCEPTION 'invoice requires an authorized operation' USING ERRCODE = '23514';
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

COMMIT;
