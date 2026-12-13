BEGIN;

CREATE TABLE reconciliation_request (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    operation_id uuid NOT NULL REFERENCES invoice_operation (id),
    requested_by_operator_id uuid NOT NULL REFERENCES operator (id),
    state text NOT NULL CHECK (state IN ('requested', 'claimed', 'completed', 'failed')),
    claimed_by_worker_instance_id uuid REFERENCES worker_instance (id),
    claimed_by_worker_id text,
    claimed_by_process_epoch uuid REFERENCES worker_instance (process_epoch),
    lease_id uuid REFERENCES mk_usage_lease (id),
    result text CHECK (result IN ('authorized', 'uncertain', 'failed')),
    error_code text,
    error_message text,
    requested_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (state = 'requested' AND claimed_by_worker_instance_id IS NULL AND lease_id IS NULL)
        OR (state IN ('claimed', 'completed', 'failed'))
    ),
    CHECK (
        (state IN ('completed', 'failed') AND finished_at IS NOT NULL)
        OR (state IN ('requested', 'claimed') AND finished_at IS NULL)
    )
);

CREATE UNIQUE INDEX reconciliation_request_one_active_idx
    ON reconciliation_request (operation_id)
    WHERE state IN ('requested', 'claimed');

CREATE INDEX reconciliation_request_state_requested_idx
    ON reconciliation_request (state, requested_at)
    WHERE state = 'requested';

CREATE INDEX reconciliation_request_operation_idx
    ON reconciliation_request (operation_id, requested_at DESC);

-- Add reconciliation audit event type.
ALTER TABLE operator_audit_event
    DROP CONSTRAINT IF EXISTS operator_audit_event_event_type_check;
ALTER TABLE operator_audit_event
    ADD CONSTRAINT operator_audit_event_event_type_check CHECK (event_type IN (
        'operator_login_succeeded',
        'operator_login_failed',
        'operator_logout',
        'operator_session_revoked',
        'operator_access_denied',
        'operator_created',
        'operator_disabled',
        'operator_enabled',
        'operator_role_changed',
        'operator_password_changed',
        'operator_bootstrap_created',
        'reconciliation_requested'
    ));

COMMIT;