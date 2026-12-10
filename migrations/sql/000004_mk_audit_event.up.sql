BEGIN;

CREATE TABLE mk_audit_event (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    event_type text NOT NULL CHECK (event_type IN (
        'mk_created', 'mk_provisioned', 'mk_activated', 'mk_retirement_started',
        'mk_retired', 'mk_destroyed', 'dek_generated', 'dek_wrapped', 'dek_rewrapped',
        'dek_rotated', 'dek_quarantined', 'dek_purged', 'worker_admitted',
        'worker_access_revoked', 'lease_started', 'lease_stalled', 'lease_resolved',
        'lease_manually_resolved', 'worker_termination_evidence'
    )),
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    actor_type text NOT NULL CHECK (actor_type IN ('operator', 'worker', 'automated')),
    actor_id uuid CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    actor_worker_instance_id uuid REFERENCES worker_instance (id),
    crypto_environment text NOT NULL CHECK (crypto_environment COLLATE "C" ~ '^[a-z0-9-]{1,16}$'),
    mk_version bigint CHECK (mk_version BETWEEN 1 AND 4294967295),
    credential_id uuid,
    dek_version bigint CHECK (dek_version BETWEEN 1 AND 4294967295),
    dek_wrapper_id bigint REFERENCES dek_wrapper (id),
    worker_instance_id uuid REFERENCES worker_instance (id),
    lease_id uuid REFERENCES mk_usage_lease (id),
    operation_id uuid CHECK (operation_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    result text NOT NULL CHECK (result IN ('success', 'failure')),
    evidence_ref uuid CHECK (evidence_ref <> '00000000-0000-0000-0000-000000000000'::uuid),
    attempted_mk_version bigint CHECK (attempted_mk_version BETWEEN 1 AND 4294967295),
    attempted_credential_id uuid CHECK (attempted_credential_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    attempted_dek_version bigint CHECK (attempted_dek_version BETWEEN 1 AND 4294967295),
    attempted_worker_instance_id uuid CHECK (attempted_worker_instance_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    FOREIGN KEY (crypto_environment, mk_version)
        REFERENCES mk_lifecycle (crypto_environment, mk_version),
    FOREIGN KEY (credential_id, crypto_environment)
        REFERENCES fiscal_credential (id, crypto_environment),
    FOREIGN KEY (credential_id, dek_version, crypto_environment)
        REFERENCES credential_dek (credential_id, dek_version, crypto_environment),
    CHECK ((actor_type = 'worker' AND actor_worker_instance_id IS NOT NULL AND actor_id IS NULL)
        OR (actor_type IN ('operator', 'automated') AND actor_id IS NOT NULL AND actor_worker_instance_id IS NULL)),
    CHECK (dek_version IS NULL OR credential_id IS NOT NULL),
    CHECK (attempted_dek_version IS NULL OR attempted_credential_id IS NOT NULL OR credential_id IS NOT NULL),
    CHECK (result = 'failure' OR (attempted_mk_version IS NULL AND attempted_credential_id IS NULL
        AND attempted_dek_version IS NULL AND attempted_worker_instance_id IS NULL)),
    CHECK (attempted_mk_version IS NULL OR mk_version IS NULL OR attempted_mk_version = mk_version),
    CHECK (attempted_credential_id IS NULL OR credential_id IS NULL OR attempted_credential_id = credential_id),
    CHECK (attempted_dek_version IS NULL OR dek_version IS NULL OR attempted_dek_version = dek_version),
    CHECK (attempted_worker_instance_id IS NULL OR worker_instance_id IS NULL
        OR attempted_worker_instance_id = worker_instance_id),
    CHECK (mk_version IS NOT NULL OR credential_id IS NOT NULL
        OR worker_instance_id IS NOT NULL OR lease_id IS NOT NULL OR operation_id IS NOT NULL OR attempted_mk_version IS NOT NULL
        OR attempted_credential_id IS NOT NULL OR attempted_worker_instance_id IS NOT NULL),
    CHECK (result = 'failure' OR (
        (event_type IN ('mk_created', 'mk_provisioned', 'mk_activated', 'mk_retirement_started',
            'mk_retired', 'mk_destroyed') AND mk_version IS NOT NULL)
        OR (event_type IN ('dek_generated', 'dek_rotated', 'dek_quarantined')
            AND credential_id IS NOT NULL AND dek_version IS NOT NULL)
        OR (event_type IN ('dek_wrapped', 'dek_rewrapped', 'dek_purged')
            AND credential_id IS NOT NULL AND dek_version IS NOT NULL AND mk_version IS NOT NULL
            AND dek_wrapper_id IS NOT NULL)
        OR (event_type IN ('worker_admitted', 'worker_termination_evidence') AND worker_instance_id IS NOT NULL)
        OR (event_type = 'worker_access_revoked' AND worker_instance_id IS NOT NULL AND mk_version IS NOT NULL)
        OR (event_type IN ('lease_started', 'lease_stalled', 'lease_resolved', 'lease_manually_resolved')
            AND worker_instance_id IS NOT NULL AND mk_version IS NOT NULL AND operation_id IS NOT NULL AND lease_id IS NOT NULL)
    ))
);

CREATE INDEX mk_audit_event_occurred_idx ON mk_audit_event (occurred_at);
CREATE INDEX mk_audit_event_type_time_idx ON mk_audit_event (event_type, occurred_at);
CREATE INDEX mk_audit_event_actor_idx ON mk_audit_event (actor_type, actor_id, occurred_at);
CREATE INDEX mk_audit_event_actor_worker_idx ON mk_audit_event (actor_worker_instance_id, occurred_at)
    WHERE actor_worker_instance_id IS NOT NULL;
CREATE INDEX mk_audit_event_mk_idx ON mk_audit_event (crypto_environment, mk_version, occurred_at)
    WHERE mk_version IS NOT NULL;
CREATE INDEX mk_audit_event_credential_idx ON mk_audit_event (credential_id, dek_version, occurred_at)
    WHERE credential_id IS NOT NULL;
CREATE INDEX mk_audit_event_wrapper_idx ON mk_audit_event (dek_wrapper_id, occurred_at)
    WHERE dek_wrapper_id IS NOT NULL;
CREATE INDEX mk_audit_event_worker_idx ON mk_audit_event (worker_instance_id, occurred_at)
    WHERE worker_instance_id IS NOT NULL;
CREATE INDEX mk_audit_event_lease_idx ON mk_audit_event (lease_id, occurred_at) WHERE lease_id IS NOT NULL;
CREATE INDEX mk_audit_event_operation_idx ON mk_audit_event (operation_id, occurred_at)
    WHERE operation_id IS NOT NULL;
CREATE INDEX mk_audit_event_attempted_mk_idx ON mk_audit_event (crypto_environment, attempted_mk_version, occurred_at)
    WHERE attempted_mk_version IS NOT NULL;
CREATE INDEX mk_audit_event_attempted_credential_idx ON mk_audit_event (attempted_credential_id, attempted_dek_version, occurred_at)
    WHERE attempted_credential_id IS NOT NULL;
CREATE INDEX mk_audit_event_attempted_worker_idx ON mk_audit_event (attempted_worker_instance_id, occurred_at)
    WHERE attempted_worker_instance_id IS NOT NULL;

CREATE FUNCTION check_mk_audit_event_references() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.dek_wrapper_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM dek_wrapper w WHERE w.id = NEW.dek_wrapper_id AND (
            (w.crypto_environment, w.credential_id, w.dek_version, w.mk_version)
            IS DISTINCT FROM
            (NEW.crypto_environment, NEW.credential_id, NEW.dek_version, NEW.mk_version)
        )
    ) THEN
        RAISE EXCEPTION 'audit event wrapper references do not match' USING ERRCODE = '23514';
    END IF;
    IF NEW.lease_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM mk_usage_lease l WHERE l.id = NEW.lease_id AND (
            l.crypto_environment <> NEW.crypto_environment
            OR (NEW.mk_version IS NOT NULL AND l.mk_version <> NEW.mk_version)
            OR (NEW.attempted_mk_version IS NOT NULL AND l.mk_version <> NEW.attempted_mk_version)
            OR (NEW.worker_instance_id IS NOT NULL AND l.worker_instance_id <> NEW.worker_instance_id)
            OR (NEW.attempted_worker_instance_id IS NOT NULL AND l.worker_instance_id <> NEW.attempted_worker_instance_id)
            OR (NEW.operation_id IS NOT NULL AND l.operation_id <> NEW.operation_id)
        )
    ) THEN
        RAISE EXCEPTION 'audit event lease references do not match' USING ERRCODE = '23514';
    END IF;
    IF NEW.result = 'success' AND NEW.event_type = 'worker_access_revoked' AND NOT EXISTS (
        SELECT 1 FROM worker_mk_access a WHERE a.worker_instance_id = NEW.worker_instance_id
            AND a.crypto_environment = NEW.crypto_environment AND a.mk_version = NEW.mk_version
    ) THEN
        RAISE EXCEPTION 'audit event worker access does not exist' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mk_audit_event_reference_check BEFORE INSERT ON mk_audit_event
    FOR EACH ROW EXECUTE FUNCTION check_mk_audit_event_references();

CREATE FUNCTION prevent_mk_audit_event_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'MK audit events are append-only' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER mk_audit_event_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON mk_audit_event
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_mk_audit_event_change();

COMMIT;
