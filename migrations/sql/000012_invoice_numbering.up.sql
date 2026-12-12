BEGIN;

ALTER TABLE invoice_operation
    ADD COLUMN issuer_cuit text,
    ADD COLUMN cbte_number bigint;

UPDATE invoice_operation o
SET issuer_cuit = t.cuit
FROM tenant t
WHERE t.id = o.tenant_id;

ALTER TABLE invoice_operation
    ALTER COLUMN issuer_cuit SET NOT NULL;

ALTER TABLE invoice_operation
    ADD CONSTRAINT invoice_operation_issuer_cuit_check
        CHECK (issuer_cuit COLLATE "C" ~ '^[0-9]{11}$'),
    ADD CONSTRAINT invoice_operation_tenant_cuit_fk
        FOREIGN KEY (tenant_id, issuer_cuit) REFERENCES tenant (id, cuit),
    ADD CONSTRAINT invoice_operation_cbte_number_check
        CHECK (cbte_number IS NULL OR cbte_number > 0);

CREATE UNIQUE INDEX invoice_operation_cbte_number_idx
    ON invoice_operation (issuer_cuit, arca_environment, pos_number, cbte_type, cbte_number)
    WHERE cbte_number IS NOT NULL AND state <> 'rejected';

CREATE INDEX invoice_operation_number_state_idx
    ON invoice_operation (issuer_cuit, arca_environment, pos_number, cbte_type, state)
    WHERE cbte_number IS NOT NULL;

CREATE INDEX invoice_operation_rejected_number_idx
    ON invoice_operation (issuer_cuit, arca_environment, pos_number, cbte_type, cbte_number)
    WHERE state = 'rejected' AND cbte_number IS NOT NULL;

CREATE FUNCTION set_invoice_operation_issuer() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.issuer_cuit IS NOT NULL THEN
            RAISE EXCEPTION 'operation issuer_cuit is derived from the tenant'
                USING ERRCODE = '23514';
        END IF;
        SELECT cuit INTO NEW.issuer_cuit FROM tenant WHERE id = NEW.tenant_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'operation tenant does not exist' USING ERRCODE = '23503';
        END IF;
    ELSIF NEW.issuer_cuit IS DISTINCT FROM OLD.issuer_cuit THEN
        RAISE EXCEPTION 'operation issuer_cuit is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER invoice_operation_issuer
    BEFORE INSERT OR UPDATE OF tenant_id, issuer_cuit ON invoice_operation
    FOR EACH ROW EXECUTE FUNCTION set_invoice_operation_issuer();

CREATE FUNCTION protect_invoice_operation_number() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.cbte_number IS NOT NULL AND NEW.cbte_number IS DISTINCT FROM OLD.cbte_number THEN
        RAISE EXCEPTION 'operation number is immutable once assigned'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER invoice_operation_number_immutable
    BEFORE UPDATE ON invoice_operation
    FOR EACH ROW EXECUTE FUNCTION protect_invoice_operation_number();

CREATE TABLE invoice_number_sequence (
    issuer_cuit text NOT NULL
        CHECK (issuer_cuit COLLATE "C" ~ '^[0-9]{11}$'),
    arca_environment text NOT NULL
        CHECK (arca_environment IN ('sandbox', 'production')),
    pos_number integer NOT NULL CHECK (pos_number > 0),
    cbte_type integer NOT NULL CHECK (cbte_type > 0),
    last_authorized bigint NOT NULL DEFAULT 0 CHECK (last_authorized >= 0),
    last_reserved bigint NOT NULL CHECK (last_reserved >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer_cuit, arca_environment, pos_number, cbte_type),
    FOREIGN KEY (issuer_cuit) REFERENCES tenant (cuit)
);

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
