BEGIN;

CREATE TABLE issuance_attempt (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    operation_id uuid NOT NULL REFERENCES invoice_operation (id),
    attempt_number integer NOT NULL,
    attempt_kind text NOT NULL,
    status text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    transport_error_code text,
    transport_error_message text,
    arca_result_code text,
    arca_result_message text,
    response_hash bytea,
    timed_out boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT issuance_attempt_operation_number_key
        UNIQUE (operation_id, attempt_number),

    CONSTRAINT issuance_attempt_operation_id_key
        UNIQUE (operation_id, id),

    CONSTRAINT issuance_attempt_number_check
        CHECK (attempt_number > 0),

    CONSTRAINT issuance_attempt_kind_check
        CHECK (attempt_kind IN ('issuance', 'reconciliation')),

    CONSTRAINT issuance_attempt_status_check
        CHECK (status IN ('started', 'transport_failed', 'arca_rejected', 'arca_authorized', 'uncertain')),

    CONSTRAINT issuance_attempt_finished_check
        CHECK (
            (status = 'started' AND finished_at IS NULL)
            OR
            (status IN ('transport_failed', 'arca_rejected', 'arca_authorized', 'uncertain')
                AND finished_at IS NOT NULL)
        ),

    CONSTRAINT issuance_attempt_response_hash_check
        CHECK (response_hash IS NULL OR octet_length(response_hash) = 32)
);

CREATE UNIQUE INDEX issuance_attempt_one_active_idx
    ON issuance_attempt (operation_id)
    WHERE status = 'started';

CREATE INDEX issuance_attempt_operation_status_idx
    ON issuance_attempt (operation_id, status, attempt_number DESC);

COMMIT;
