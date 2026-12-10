BEGIN;

CREATE TABLE operator (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    username text NOT NULL UNIQUE
        CHECK (username = lower(btrim(username))
               AND username ~ '^[a-z0-9._-]{3,64}$'),
    password_hash text NOT NULL CHECK (length(btrim(password_hash)) > 0),
    role text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    state text NOT NULL CHECK (state IN ('active', 'disabled')),
    password_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    CHECK (
        (state = 'active' AND disabled_at IS NULL)
        OR (state = 'disabled' AND disabled_at IS NOT NULL AND disabled_at >= created_at)
    )
);

CREATE TABLE operator_session (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    operator_id uuid NOT NULL REFERENCES operator(id),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    csrf_token_hash bytea NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text CHECK (revoke_reason IN (
        'logout', 'password_changed', 'operator_disabled',
        'session_expired', 'manual_revocation'
    )),
    client_ip inet,
    user_agent text CHECK (user_agent IS NULL OR length(user_agent) <= 512),
    CHECK (last_seen_at >= created_at),
    CHECK (expires_at > created_at),
    CHECK (idle_expires_at > created_at),
    CHECK (idle_expires_at <= expires_at),
    CHECK (
        (revoked_at IS NULL AND revoke_reason IS NULL)
        OR (revoked_at IS NOT NULL AND revoke_reason IS NOT NULL AND revoked_at >= created_at)
    )
);

CREATE INDEX operator_session_operator_idx
    ON operator_session (operator_id, created_at DESC);

CREATE INDEX operator_session_expiry_idx
    ON operator_session (expires_at, idle_expires_at);

CREATE TABLE operator_login_throttle (
    key_type text NOT NULL CHECK (key_type IN ('username', 'ip')),
    key_value text NOT NULL CHECK (length(btrim(key_value)) > 0),
    window_started_at timestamptz NOT NULL,
    failed_count integer NOT NULL CHECK (failed_count >= 0),
    locked_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (key_type, key_value),
    CHECK (locked_until IS NULL OR locked_until >= window_started_at)
);

CREATE TABLE operator_audit_event (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    event_type text NOT NULL CHECK (event_type IN (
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
        'operator_bootstrap_created'
    )),
    result text NOT NULL CHECK (result IN ('success', 'failure')),
    actor_operator_id uuid REFERENCES operator(id),
    target_operator_id uuid REFERENCES operator(id),
    session_id uuid REFERENCES operator_session(id),
    username text CHECK (username IS NULL OR (username = lower(btrim(username)) AND length(username) <= 64)),
    client_ip inet,
    user_agent text CHECK (user_agent IS NULL OR length(user_agent) <= 512),
    reason_code text CHECK (reason_code IS NULL OR reason_code ~ '^[a-z_]{1,32}$')
);

CREATE INDEX operator_audit_event_time_idx
    ON operator_audit_event (occurred_at DESC);

CREATE INDEX operator_audit_event_actor_idx
    ON operator_audit_event (actor_operator_id, occurred_at DESC)
    WHERE actor_operator_id IS NOT NULL;

CREATE INDEX operator_audit_event_target_idx
    ON operator_audit_event (target_operator_id, occurred_at DESC)
    WHERE target_operator_id IS NOT NULL;

CREATE INDEX operator_audit_event_username_idx
    ON operator_audit_event (username, occurred_at DESC)
    WHERE username IS NOT NULL;

CREATE INDEX operator_audit_event_ip_idx
    ON operator_audit_event (client_ip, occurred_at DESC)
    WHERE client_ip IS NOT NULL;

CREATE FUNCTION prevent_operator_audit_event_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'operator audit events are append-only' USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER operator_audit_event_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON operator_audit_event
FOR EACH STATEMENT EXECUTE FUNCTION prevent_operator_audit_event_change();

CREATE FUNCTION protect_operator_session_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.operator_id, NEW.token_hash, NEW.csrf_token_hash, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.id, OLD.operator_id, OLD.token_hash, OLD.csrf_token_hash, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'operator session identity and expiry are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER operator_session_immutable
BEFORE UPDATE ON operator_session
FOR EACH ROW EXECUTE FUNCTION protect_operator_session_immutable();

COMMIT;
