BEGIN;

CREATE TABLE worker_instance (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    worker_id text NOT NULL CHECK (length(btrim(worker_id)) > 0),
    process_epoch uuid NOT NULL UNIQUE CHECK (process_epoch <> '00000000-0000-0000-0000-000000000000'::uuid),
    task_id text NOT NULL CHECK (length(btrim(task_id)) > 0),
    node_id text NOT NULL CHECK (length(btrim(node_id)) > 0),
    started_at timestamptz NOT NULL,
    terminated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, worker_id, process_epoch),
    UNIQUE (id, worker_id, process_epoch, task_id, node_id),
    CHECK (terminated_at IS NULL OR terminated_at >= started_at)
);

CREATE TABLE worker_mk_access (
    worker_instance_id uuid NOT NULL,
    worker_id text NOT NULL,
    process_epoch uuid NOT NULL,
    crypto_environment text NOT NULL,
    mk_version bigint NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'revoked')),
    granted_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (worker_instance_id, crypto_environment, mk_version),
    UNIQUE (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version),
    FOREIGN KEY (worker_instance_id, worker_id, process_epoch)
        REFERENCES worker_instance (id, worker_id, process_epoch),
    FOREIGN KEY (crypto_environment, mk_version)
        REFERENCES mk_lifecycle (crypto_environment, mk_version),
    CHECK ((state = 'active' AND revoked_at IS NULL) OR
           (state = 'revoked' AND revoked_at IS NOT NULL AND revoked_at >= granted_at))
);

CREATE INDEX worker_mk_access_mk_idx ON worker_mk_access (crypto_environment, mk_version, worker_instance_id);

CREATE TABLE mk_drain_evidence (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    worker_instance_id uuid NOT NULL,
    worker_id text NOT NULL,
    process_epoch uuid NOT NULL UNIQUE,
    task_id text NOT NULL,
    node_id text NOT NULL,
    crypto_environment text NOT NULL,
    mk_version bigint NOT NULL,
    evidence_type text NOT NULL CHECK (evidence_type IN ('graceful_shutdown', 'task_complete', 'task_failed')),
    observed_state text NOT NULL,
    exit_code integer,
    task_updated_at timestamptz,
    observed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    recorded_by text NOT NULL CHECK (length(btrim(recorded_by)) > 0),
    evidence_ref text NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
    details jsonb NOT NULL CHECK (jsonb_typeof(details) = 'object' AND details <> '{}'::jsonb),
    UNIQUE (id, worker_instance_id, worker_id, process_epoch),
    FOREIGN KEY (worker_instance_id, worker_id, process_epoch, task_id, node_id)
        REFERENCES worker_instance (id, worker_id, process_epoch, task_id, node_id),
    FOREIGN KEY (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version)
        REFERENCES worker_mk_access (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version),
    CHECK (
        (evidence_type = 'graceful_shutdown' AND observed_state = 'terminated'
            AND exit_code IS NULL AND task_updated_at IS NULL)
        OR (evidence_type = 'task_complete' AND observed_state = 'complete'
            AND exit_code IS NOT NULL AND task_updated_at IS NOT NULL)
        OR (evidence_type = 'task_failed' AND observed_state = 'failed'
            AND exit_code IS NOT NULL AND task_updated_at IS NOT NULL)
    ),
    CHECK (evidence_type <> 'task_failed' OR (
        COALESCE(jsonb_typeof(details->'process_stopped_evidence') = 'string'
            AND length(btrim(details->>'process_stopped_evidence')) > 0, false)
        AND COALESCE(jsonb_typeof(details->'no_live_replacement_evidence') = 'string'
            AND length(btrim(details->>'no_live_replacement_evidence')) > 0, false)
    )),
    CHECK (task_updated_at IS NULL OR task_updated_at <= observed_at)
);

CREATE INDEX mk_drain_evidence_mk_instance_idx
    ON mk_drain_evidence (crypto_environment, mk_version, worker_instance_id);

CREATE TABLE mk_usage_lease (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    crypto_environment text NOT NULL,
    mk_version bigint NOT NULL,
    operation_id uuid NOT NULL CHECK (operation_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    worker_instance_id uuid NOT NULL,
    worker_id text NOT NULL,
    process_epoch uuid NOT NULL,
    fence_generation numeric(20,0) NOT NULL CHECK (fence_generation BETWEEN 0 AND 18446744073709551615),
    started_at timestamptz NOT NULL,
    heartbeat_at timestamptz NOT NULL,
    stalled_at timestamptz,
    finished_at timestamptz,
    state text NOT NULL CHECK (state IN ('open', 'stalled', 'aborted', 'terminated')),
    termination_evidence_id uuid,
    resolution_evidence_ref text,
    resolved_by text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version)
        REFERENCES worker_mk_access (worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version),
    FOREIGN KEY (crypto_environment, mk_version)
        REFERENCES mk_lifecycle (crypto_environment, mk_version),
    FOREIGN KEY (termination_evidence_id, worker_instance_id, worker_id, process_epoch)
        REFERENCES mk_drain_evidence (id, worker_instance_id, worker_id, process_epoch),
    CHECK (heartbeat_at >= started_at),
    CHECK (stalled_at IS NULL OR stalled_at >= heartbeat_at),
    CHECK (finished_at IS NULL OR (finished_at >= heartbeat_at AND (stalled_at IS NULL OR finished_at >= stalled_at))),
    CHECK (stalled_at IS NULL OR state = 'stalled' OR
           (resolution_evidence_ref IS NOT NULL AND length(btrim(resolution_evidence_ref)) > 0
            AND resolved_by IS NOT NULL AND length(btrim(resolved_by)) > 0)),
    CHECK (
        (state = 'open' AND stalled_at IS NULL AND finished_at IS NULL AND termination_evidence_id IS NULL)
        OR (state = 'stalled' AND stalled_at IS NOT NULL AND finished_at IS NULL AND termination_evidence_id IS NULL)
        OR (state = 'aborted' AND finished_at IS NOT NULL AND termination_evidence_id IS NULL)
        OR (state = 'terminated' AND finished_at IS NOT NULL AND termination_evidence_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX mk_usage_lease_unresolved_operation_idx
    ON mk_usage_lease (crypto_environment, mk_version, operation_id) WHERE state IN ('open', 'stalled');
CREATE INDEX mk_usage_lease_open_mk_idx
    ON mk_usage_lease (crypto_environment, mk_version) WHERE state = 'open';
CREATE INDEX mk_usage_lease_stalled_mk_idx
    ON mk_usage_lease (crypto_environment, mk_version) WHERE state = 'stalled';
CREATE INDEX mk_usage_lease_operation_idx ON mk_usage_lease (operation_id);
CREATE INDEX mk_usage_lease_instance_state_idx ON mk_usage_lease (worker_instance_id, state);

CREATE FUNCTION prevent_worker_history_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'worker and lease history cannot be deleted' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER worker_instance_no_delete BEFORE DELETE OR TRUNCATE ON worker_instance
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_worker_history_delete();
CREATE TRIGGER worker_mk_access_no_delete BEFORE DELETE OR TRUNCATE ON worker_mk_access
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_worker_history_delete();
CREATE TRIGGER mk_usage_lease_no_delete BEFORE DELETE OR TRUNCATE ON mk_usage_lease
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_worker_history_delete();
CREATE TRIGGER mk_drain_evidence_no_delete BEFORE DELETE OR TRUNCATE ON mk_drain_evidence
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_worker_history_delete();
CREATE TRIGGER mk_drain_evidence_no_update BEFORE UPDATE ON mk_drain_evidence
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_worker_history_delete();

CREATE FUNCTION protect_worker_instance() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.worker_id, NEW.process_epoch, NEW.task_id, NEW.node_id, NEW.started_at, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.worker_id, OLD.process_epoch, OLD.task_id, OLD.node_id, OLD.started_at, OLD.created_at)
       OR (OLD.terminated_at IS NOT NULL AND NEW.terminated_at IS DISTINCT FROM OLD.terminated_at) THEN
        RAISE EXCEPTION 'worker instance identity and termination are immutable' USING ERRCODE = '23514';
    END IF;
    IF OLD.terminated_at IS NULL AND NEW.terminated_at IS NOT NULL THEN
        IF current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'worker termination requires READ COMMITTED isolation' USING ERRCODE = '0A000';
        END IF;
        IF EXISTS (SELECT 1 FROM mk_usage_lease WHERE worker_instance_id = OLD.id AND state = 'open') THEN
            RAISE EXCEPTION 'worker has open leases' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER worker_instance_protect BEFORE UPDATE ON worker_instance
    FOR EACH ROW EXECUTE FUNCTION protect_worker_instance();

CREATE FUNCTION protect_worker_mk_access() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.worker_instance_id, NEW.worker_id, NEW.process_epoch, NEW.crypto_environment,
        NEW.mk_version, NEW.granted_at, NEW.created_at)
       IS DISTINCT FROM
       (OLD.worker_instance_id, OLD.worker_id, OLD.process_epoch, OLD.crypto_environment,
        OLD.mk_version, OLD.granted_at, OLD.created_at)
       OR (OLD.state = 'revoked' AND (NEW.state, NEW.revoked_at) IS DISTINCT FROM (OLD.state, OLD.revoked_at)) THEN
        RAISE EXCEPTION 'worker MK access identity and revocation are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER worker_mk_access_protect BEFORE UPDATE ON worker_mk_access
    FOR EACH ROW EXECUTE FUNCTION protect_worker_mk_access();

CREATE FUNCTION check_mk_lease_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    mk mk_lifecycle%ROWTYPE;
    worker_terminated timestamptz;
    access_state text;
BEGIN
    IF NEW.state <> 'open' THEN
        RAISE EXCEPTION 'new lease must be open' USING ERRCODE = '23514';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'lease admission requires READ COMMITTED isolation' USING ERRCODE = '0A000';
    END IF;
    SELECT * INTO mk FROM mk_lifecycle
    WHERE crypto_environment = NEW.crypto_environment AND mk_version = NEW.mk_version FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'lease MK does not exist' USING ERRCODE = '23503';
    END IF;
    IF mk.state <> 'active' OR mk.fence_generation <> NEW.fence_generation THEN
        RAISE EXCEPTION 'lease MK state or fence generation is invalid' USING ERRCODE = '23514';
    END IF;
    SELECT terminated_at INTO worker_terminated FROM worker_instance
    WHERE id = NEW.worker_instance_id AND worker_id = NEW.worker_id AND process_epoch = NEW.process_epoch FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'lease worker instance does not exist' USING ERRCODE = '23503';
    END IF;
    IF worker_terminated IS NOT NULL THEN
        RAISE EXCEPTION 'lease worker instance is terminated' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM mk_drain_evidence WHERE process_epoch = NEW.process_epoch) THEN
        RAISE EXCEPTION 'lease worker instance has termination evidence' USING ERRCODE = '23514';
    END IF;
    SELECT state INTO access_state FROM worker_mk_access
    WHERE worker_instance_id = NEW.worker_instance_id AND worker_id = NEW.worker_id
      AND process_epoch = NEW.process_epoch AND crypto_environment = NEW.crypto_environment
      AND mk_version = NEW.mk_version FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'lease worker MK access does not exist' USING ERRCODE = '23503';
    END IF;
    IF access_state <> 'active' THEN
        RAISE EXCEPTION 'lease worker MK access is revoked' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mk_usage_lease_admission BEFORE INSERT ON mk_usage_lease
    FOR EACH ROW EXECUTE FUNCTION check_mk_lease_insert();

CREATE FUNCTION protect_mk_usage_lease() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.crypto_environment, NEW.mk_version, NEW.operation_id, NEW.worker_instance_id,
        NEW.worker_id, NEW.process_epoch, NEW.fence_generation, NEW.started_at, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.crypto_environment, OLD.mk_version, OLD.operation_id, OLD.worker_instance_id,
        OLD.worker_id, OLD.process_epoch, OLD.fence_generation, OLD.started_at, OLD.created_at) THEN
        RAISE EXCEPTION 'lease identity and fence are immutable' USING ERRCODE = '23514';
    END IF;
    IF (OLD.state IN ('aborted', 'terminated') AND NEW IS DISTINCT FROM OLD)
       OR (OLD.state = 'stalled' AND NEW.state NOT IN ('stalled', 'aborted', 'terminated'))
       OR (OLD.state = 'stalled' AND (NEW.heartbeat_at, NEW.stalled_at) IS DISTINCT FROM (OLD.heartbeat_at, OLD.stalled_at))
       OR NEW.heartbeat_at < OLD.heartbeat_at THEN
        RAISE EXCEPTION 'invalid lease transition or heartbeat' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mk_usage_lease_protect BEFORE UPDATE ON mk_usage_lease
    FOR EACH ROW EXECUTE FUNCTION protect_mk_usage_lease();

CREATE FUNCTION check_drain_evidence() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    worker_terminated timestamptz;
BEGIN
    SELECT terminated_at INTO worker_terminated FROM worker_instance
    WHERE id = NEW.worker_instance_id AND worker_id = NEW.worker_id AND process_epoch = NEW.process_epoch FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'evidence worker instance does not exist' USING ERRCODE = '23503';
    END IF;
    IF NEW.evidence_type = 'graceful_shutdown' THEN
        IF current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'graceful evidence requires READ COMMITTED isolation' USING ERRCODE = '0A000';
        END IF;
        IF worker_terminated IS NULL OR NEW.observed_at < worker_terminated THEN
            RAISE EXCEPTION 'graceful evidence requires a terminated worker' USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT 1 FROM mk_usage_lease
                   WHERE worker_instance_id = NEW.worker_instance_id AND state IN ('open', 'stalled')) THEN
            RAISE EXCEPTION 'graceful evidence requires finalized leases' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mk_drain_evidence_insert_check BEFORE INSERT ON mk_drain_evidence
    FOR EACH ROW EXECUTE FUNCTION check_drain_evidence();

COMMIT;
