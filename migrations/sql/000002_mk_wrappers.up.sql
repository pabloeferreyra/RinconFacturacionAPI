BEGIN;

CREATE TABLE mk_lifecycle (
    crypto_environment text NOT NULL CHECK (crypto_environment COLLATE "C" ~ '^[a-z0-9-]{1,16}$'),
    mk_version bigint NOT NULL CHECK (mk_version BETWEEN 1 AND 4294967295),
    state text NOT NULL CHECK (state IN ('active', 'retiring', 'retired', 'destroyed')),
    fence_generation numeric(20,0) NOT NULL CHECK (fence_generation BETWEEN 0 AND 18446744073709551615),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz,
    destroyed_at timestamptz,
    destruction_evidence text,
    PRIMARY KEY (crypto_environment, mk_version),
    CHECK (state NOT IN ('retired', 'destroyed') OR retired_at IS NOT NULL),
    CHECK ((state = 'destroyed') = (destroyed_at IS NOT NULL)),
    CHECK (state <> 'destroyed' OR destruction_evidence IS NOT NULL)
);

CREATE TABLE dek_wrapper (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    credential_id uuid NOT NULL,
    dek_version bigint NOT NULL,
    mk_version bigint NOT NULL,
    crypto_environment text NOT NULL,
    wrapped_dek bytea NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ctx_schema smallint NOT NULL CHECK (ctx_schema BETWEEN 0 AND 255),
    ctx_bytes bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'superseded', 'archived', 'quarantined', 'purged')),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    purged_at timestamptz,
    purge_reason text,
    FOREIGN KEY (credential_id, dek_version, crypto_environment)
        REFERENCES credential_dek (credential_id, dek_version, crypto_environment),
    FOREIGN KEY (crypto_environment, mk_version)
        REFERENCES mk_lifecycle (crypto_environment, mk_version),
    UNIQUE (credential_id, dek_version, mk_version),
    UNIQUE (crypto_environment, mk_version, nonce),
    CHECK (
        (state = 'purged' AND octet_length(wrapped_dek) = 0 AND purged_at IS NOT NULL AND purge_reason IS NOT NULL)
        OR
        (state <> 'purged' AND octet_length(wrapped_dek) = 48 AND purged_at IS NULL AND purge_reason IS NULL)
    )
);

CREATE UNIQUE INDEX dek_wrapper_one_active_idx
    ON dek_wrapper (credential_id, dek_version) WHERE state = 'active';

CREATE INDEX dek_wrapper_mk_state_idx
    ON dek_wrapper (crypto_environment, mk_version, state, id);

CREATE FUNCTION check_dek_wrapper_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    mk_state text;
BEGIN
    IF NEW.row_version <> 1 THEN
        RAISE EXCEPTION 'new wrapper row_version must be 1' USING ERRCODE = '23514';
    END IF;
    SELECT state INTO mk_state FROM mk_lifecycle
    WHERE crypto_environment = NEW.crypto_environment AND mk_version = NEW.mk_version
    FOR SHARE;
    IF FOUND AND mk_state <> 'active' THEN
        RAISE EXCEPTION 'new wrapper requires an active MK' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dek_wrapper_insert_check
    BEFORE INSERT ON dek_wrapper
    FOR EACH ROW EXECUTE FUNCTION check_dek_wrapper_insert();

CREATE FUNCTION protect_dek_wrapper_history() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'DEK wrappers cannot be deleted' USING ERRCODE = '23514';
    END IF;
    IF (NEW.id, NEW.credential_id, NEW.dek_version, NEW.mk_version, NEW.crypto_environment,
        NEW.nonce, NEW.ctx_schema, NEW.ctx_bytes, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.credential_id, OLD.dek_version, OLD.mk_version, OLD.crypto_environment,
        OLD.nonce, OLD.ctx_schema, OLD.ctx_bytes, OLD.created_at) THEN
        RAISE EXCEPTION 'DEK wrapper identity, nonce and context are immutable' USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'purged' AND NEW.state <> 'purged' THEN
        RAISE EXCEPTION 'purged DEK wrapper cannot be restored' USING ERRCODE = '23514';
    END IF;
    IF NEW.wrapped_dek IS DISTINCT FROM OLD.wrapped_dek AND NEW.state <> 'purged' THEN
        RAISE EXCEPTION 'wrapped DEK can only be cleared on purge' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dek_wrapper_history_immutable
    BEFORE UPDATE OR DELETE ON dek_wrapper
    FOR EACH ROW EXECUTE FUNCTION protect_dek_wrapper_history();

CREATE TRIGGER dek_wrapper_no_truncate
    BEFORE TRUNCATE ON dek_wrapper
    FOR EACH STATEMENT EXECUTE FUNCTION protect_dek_wrapper_history();

CREATE FUNCTION prevent_mk_destruction_with_wrappers() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- The UPDATE may have waited for an inserter; this check needs a fresh snapshot.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'MK destruction requires READ COMMITTED isolation' USING ERRCODE = '0A000';
    END IF;
    IF EXISTS (
        SELECT 1 FROM dek_wrapper
        WHERE crypto_environment = OLD.crypto_environment
          AND mk_version = OLD.mk_version
          AND state <> 'purged'
    ) THEN
        RAISE EXCEPTION 'MK has non-purged DEK wrappers' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mk_destruction_dependency_check
    BEFORE UPDATE OF state ON mk_lifecycle
    FOR EACH ROW
    WHEN (NEW.state = 'destroyed' AND OLD.state IS DISTINCT FROM 'destroyed')
    EXECUTE FUNCTION prevent_mk_destruction_with_wrappers();

COMMIT;
