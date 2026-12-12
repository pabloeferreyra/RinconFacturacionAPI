BEGIN;

CREATE TABLE invoice (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    operation_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    fiscal_credential_id uuid NOT NULL,
    arca_environment text NOT NULL,
    issuer_cuit text NOT NULL,
    pos_number integer NOT NULL,
    cbte_type integer NOT NULL,
    cbte_number bigint NOT NULL,
    cae text NOT NULL,
    cae_expiration_date date NOT NULL,
    issue_date date NOT NULL,
    total_amount numeric(18,2) NOT NULL,
    authorized_snapshot jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT invoice_operation_scope_fk
        FOREIGN KEY (operation_id, tenant_id, application_id, fiscal_credential_id, arca_environment,
                    pos_number, cbte_type, issue_date)
        REFERENCES invoice_operation (id, tenant_id, application_id, fiscal_credential_id, arca_environment,
                                      pos_number, cbte_type, issue_date),

    CONSTRAINT invoice_attempt_fk
        FOREIGN KEY (operation_id, attempt_id)
        REFERENCES issuance_attempt (operation_id, id),

    CONSTRAINT invoice_tenant_cuit_fk
        FOREIGN KEY (tenant_id, issuer_cuit)
        REFERENCES tenant (id, cuit),

    CONSTRAINT invoice_operation_unique
        UNIQUE (operation_id),

    CONSTRAINT invoice_fiscal_identity_unique
        UNIQUE (issuer_cuit, arca_environment, pos_number, cbte_type, cbte_number),

    CONSTRAINT invoice_snapshot_check
        CHECK (jsonb_typeof(authorized_snapshot) = 'object'),

    CONSTRAINT invoice_cae_check
        CHECK (length(btrim(cae)) > 0)
);

CREATE INDEX invoice_tenant_issue_date_idx
    ON invoice (tenant_id, issue_date DESC);

CREATE INDEX invoice_attempt_idx
    ON invoice (attempt_id);

CREATE FUNCTION check_invoice_authorization() RETURNS trigger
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

CREATE TRIGGER invoice_authorization_check
    BEFORE INSERT ON invoice
    FOR EACH ROW EXECUTE FUNCTION check_invoice_authorization();

COMMIT;
