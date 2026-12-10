BEGIN;

ALTER TABLE tenant
    ADD COLUMN state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    ADD COLUMN disabled_at timestamptz;

ALTER TABLE tenant ADD CONSTRAINT tenant_state_consistency CHECK (
    (state = 'active' AND disabled_at IS NULL)
    OR (state = 'disabled' AND disabled_at IS NOT NULL AND disabled_at >= created_at)
);

CREATE TABLE application (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    tenant_id uuid NOT NULL REFERENCES tenant(id),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100 AND name = btrim(name)),
    state text NOT NULL CHECK (state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, name),
    CHECK ((state = 'active' AND disabled_at IS NULL)
        OR (state = 'disabled' AND disabled_at IS NOT NULL AND disabled_at >= created_at))
);

CREATE TABLE api_key (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    application_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    key_hash bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    hash_key_version smallint NOT NULL CHECK (hash_key_version BETWEEN 1 AND 32767),
    key_prefix text NOT NULL CHECK (key_prefix COLLATE "C" ~ '^[A-Za-z0-9_-]{8}$'),
    state text NOT NULL CHECK (state IN ('active', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    revoked_reason text CHECK (revoked_reason IN ('rotated', 'manual', 'application_disabled', 'tenant_disabled')),
    replaced_by_key_id uuid,
    FOREIGN KEY (application_id, tenant_id) REFERENCES application (id, tenant_id),
    FOREIGN KEY (replaced_by_key_id, application_id, tenant_id) REFERENCES api_key (id, application_id, tenant_id),
    UNIQUE (id, application_id, tenant_id),
    CHECK (replaced_by_key_id IS NULL OR replaced_by_key_id <> id),
    CHECK ((state = 'active' AND revoked_at IS NULL AND revoked_reason IS NULL)
        OR (state = 'revoked' AND revoked_at IS NOT NULL AND revoked_reason IS NOT NULL AND revoked_at >= created_at)),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK (last_used_at IS NULL OR last_used_at >= created_at)
);

CREATE TABLE api_audit_event (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    event_type text NOT NULL CHECK (event_type IN (
        'application_created', 'application_disabled', 'application_enabled',
        'tenant_disabled', 'tenant_enabled', 'api_key_issued', 'api_key_rotated',
        'api_key_revoked', 'api_key_auth_rejected'
    )),
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    actor_type text NOT NULL CHECK (actor_type IN ('operator', 'automated', 'client')),
    actor_id uuid CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    tenant_id uuid,
    application_id uuid,
    api_key_id uuid,
    result text NOT NULL CHECK (result IN ('success', 'failure')),
    reason_code text CHECK (reason_code COLLATE "C" ~ '^[a-z_]{1,32}$'),
    attempted_key_id uuid CHECK (attempted_key_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    attempted_tenant_id uuid CHECK (attempted_tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    FOREIGN KEY (tenant_id) REFERENCES tenant(id),
    FOREIGN KEY (application_id, tenant_id) REFERENCES application (id, tenant_id),
    FOREIGN KEY (api_key_id, application_id, tenant_id) REFERENCES api_key (id, application_id, tenant_id),
    CHECK (application_id IS NULL OR tenant_id IS NOT NULL),
    CHECK (api_key_id IS NULL OR application_id IS NOT NULL),
    CHECK ((event_type = 'api_key_auth_rejected') = (result = 'failure')),
    CHECK (event_type <> 'api_key_auth_rejected' OR reason_code IS NOT NULL),
    CHECK (event_type <> 'api_key_auth_rejected' OR attempted_key_id IS NOT NULL OR attempted_tenant_id IS NOT NULL),
    CHECK (event_type NOT IN ('application_created', 'application_disabled', 'application_enabled') OR application_id IS NOT NULL),
    CHECK (event_type NOT IN ('application_created', 'application_disabled', 'application_enabled', 'tenant_disabled', 'tenant_enabled')
        OR actor_id IS NOT NULL),
    CHECK (event_type NOT IN ('tenant_disabled', 'tenant_enabled')
        OR (tenant_id IS NOT NULL AND application_id IS NULL AND api_key_id IS NULL)),
    CHECK (event_type NOT IN ('api_key_issued', 'api_key_rotated', 'api_key_revoked')
        OR (api_key_id IS NOT NULL AND application_id IS NOT NULL AND tenant_id IS NOT NULL)),
    CHECK (api_key_id IS NULL OR attempted_key_id IS NULL OR attempted_key_id = api_key_id),
    CHECK (tenant_id IS NULL OR attempted_tenant_id IS NULL OR attempted_tenant_id = tenant_id)
);

CREATE UNIQUE INDEX api_key_hash_key ON api_key (key_hash);
CREATE UNIQUE INDEX api_key_successor_key ON api_key (replaced_by_key_id) WHERE replaced_by_key_id IS NOT NULL;
CREATE INDEX api_key_application_state_idx ON api_key (application_id, state, created_at DESC);
CREATE INDEX api_key_tenant_created_idx ON api_key (tenant_id, created_at DESC);
CREATE INDEX api_key_active_application_idx ON api_key (application_id) WHERE state = 'active';
CREATE INDEX api_key_active_tenant_idx ON api_key (tenant_id) WHERE state = 'active';
CREATE INDEX application_tenant_state_idx ON application (tenant_id, state);
CREATE INDEX api_audit_event_occurred_idx ON api_audit_event (occurred_at);
CREATE INDEX api_audit_event_type_time_idx ON api_audit_event (event_type, occurred_at);
CREATE INDEX api_audit_event_application_idx ON api_audit_event (application_id, occurred_at) WHERE application_id IS NOT NULL;
CREATE INDEX api_audit_event_key_idx ON api_audit_event (api_key_id, occurred_at) WHERE api_key_id IS NOT NULL;
CREATE INDEX api_audit_event_attempted_key_idx ON api_audit_event (attempted_key_id, occurred_at) WHERE attempted_key_id IS NOT NULL;

CREATE FUNCTION prevent_api_key_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'API keys cannot be deleted' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER api_key_no_delete BEFORE DELETE OR TRUNCATE ON api_key
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_api_key_delete();

CREATE FUNCTION protect_api_key_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.application_id, NEW.tenant_id, NEW.key_hash, NEW.hash_key_version,
        NEW.key_prefix, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.id, OLD.application_id, OLD.tenant_id, OLD.key_hash, OLD.hash_key_version,
        OLD.key_prefix, OLD.created_at, OLD.expires_at)
       OR OLD.state = 'revoked'
       OR (OLD.replaced_by_key_id IS NOT NULL AND NEW.replaced_by_key_id IS DISTINCT FROM OLD.replaced_by_key_id) THEN
        RAISE EXCEPTION 'API key history is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER api_key_history_immutable BEFORE UPDATE ON api_key
    FOR EACH ROW EXECUTE FUNCTION protect_api_key_history();

CREATE FUNCTION check_api_key_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    application_state text;
    tenant_state text;
BEGIN
    IF NEW.state <> 'active' OR NEW.revoked_at IS NOT NULL
       OR NEW.revoked_reason IS NOT NULL OR NEW.replaced_by_key_id IS NOT NULL THEN
        RAISE EXCEPTION 'new API key must be active' USING ERRCODE = '23514';
    END IF;
    SELECT state INTO application_state FROM application WHERE id = NEW.application_id FOR SHARE;
    IF FOUND AND application_state <> 'active' THEN
        RAISE EXCEPTION 'API key requires an active application' USING ERRCODE = '23514';
    END IF;
    SELECT state INTO tenant_state FROM tenant WHERE id = NEW.tenant_id FOR SHARE;
    IF FOUND AND tenant_state <> 'active' THEN
        RAISE EXCEPTION 'API key requires an active tenant' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER api_key_insert_check BEFORE INSERT ON api_key
    FOR EACH ROW EXECUTE FUNCTION check_api_key_insert();

CREATE FUNCTION prevent_api_audit_event_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'API audit events are append-only' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER api_audit_event_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON api_audit_event
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_api_audit_event_change();

COMMIT;
