BEGIN;

ALTER TABLE tenant
    ADD CONSTRAINT tenant_id_cuit_key UNIQUE (id, cuit);

ALTER TABLE fiscal_credential
    ADD CONSTRAINT fiscal_credential_id_tenant_environment_key
    UNIQUE (id, tenant_id, arca_environment);

ALTER TABLE mk_usage_lease
    ADD COLUMN operation_fence_generation bigint;

ALTER TABLE mk_usage_lease
    ADD CONSTRAINT mk_usage_lease_operation_fence_nonnegative
    CHECK (operation_fence_generation IS NULL OR operation_fence_generation >= 0);

ALTER TABLE mk_usage_lease
    ADD CONSTRAINT mk_usage_lease_operation_fence_key
    UNIQUE (id, operation_id, operation_fence_generation);

CREATE OR REPLACE FUNCTION protect_mk_usage_lease() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.crypto_environment, NEW.mk_version, NEW.operation_id, NEW.worker_instance_id,
        NEW.worker_id, NEW.process_epoch, NEW.fence_generation, NEW.started_at, NEW.created_at,
        NEW.operation_fence_generation)
       IS DISTINCT FROM
       (OLD.id, OLD.crypto_environment, OLD.mk_version, OLD.operation_id, OLD.worker_instance_id,
        OLD.worker_id, OLD.process_epoch, OLD.fence_generation, OLD.started_at, OLD.created_at,
        OLD.operation_fence_generation) THEN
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

COMMIT;
