BEGIN;

CREATE TABLE invoice_operation (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    fiscal_credential_id uuid NOT NULL,
    arca_environment text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash bytea NOT NULL,
    request_payload jsonb NOT NULL,
    cbte_type integer NOT NULL,
    pos_number integer NOT NULL,
    issue_date date NOT NULL,
    state text NOT NULL,
    fence_generation bigint NOT NULL DEFAULT 0,
    processing_lease_id uuid,
    processing_fence_generation bigint,
    error_code text,
    error_message text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    started_processing_at timestamptz,
    finished_at timestamptz,

    CONSTRAINT invoice_operation_application_fk
        FOREIGN KEY (application_id, tenant_id)
        REFERENCES application (id, tenant_id),

    CONSTRAINT invoice_operation_credential_fk
        FOREIGN KEY (fiscal_credential_id, tenant_id, arca_environment)
        REFERENCES fiscal_credential (id, tenant_id, arca_environment),

    CONSTRAINT invoice_operation_lease_fk
        FOREIGN KEY (processing_lease_id, id, processing_fence_generation)
        REFERENCES mk_usage_lease (id, operation_id, operation_fence_generation),

    CONSTRAINT invoice_operation_idempotency_key
        UNIQUE (tenant_id, application_id, idempotency_key),

    CONSTRAINT invoice_operation_scope_key
        UNIQUE (id, tenant_id, application_id, fiscal_credential_id, arca_environment,
                pos_number, cbte_type, issue_date),

    CONSTRAINT invoice_operation_environment_check
        CHECK (arca_environment IN ('sandbox', 'production')),

    CONSTRAINT invoice_operation_idempotency_key_check
        CHECK (idempotency_key <> '' AND idempotency_key COLLATE "C" !~ '[[:cntrl:]]'),

    CONSTRAINT invoice_operation_request_hash_check
        CHECK (octet_length(request_hash) = 32),

    CONSTRAINT invoice_operation_request_payload_check
        CHECK (jsonb_typeof(request_payload) = 'object'),

    CONSTRAINT invoice_operation_state_check
        CHECK (state IN ('pending', 'processing', 'uncertain', 'authorized', 'rejected')),

    CONSTRAINT invoice_operation_fence_generation_check
        CHECK (fence_generation >= 0),

    CONSTRAINT invoice_operation_processing_check
        CHECK (
            (state = 'processing'
                AND processing_lease_id IS NOT NULL
                AND processing_fence_generation IS NOT NULL
                AND processing_fence_generation = fence_generation)
            OR
            (state <> 'processing'
                AND processing_lease_id IS NULL
                AND processing_fence_generation IS NULL)
        )
);

CREATE INDEX invoice_operation_tenant_application_state_idx
    ON invoice_operation (tenant_id, application_id, state, created_at DESC);

CREATE INDEX invoice_operation_credential_environment_idx
    ON invoice_operation (fiscal_credential_id, arca_environment, state);

CREATE INDEX invoice_operation_processing_lease_idx
    ON invoice_operation (processing_lease_id)
    WHERE processing_lease_id IS NOT NULL;

COMMIT;
