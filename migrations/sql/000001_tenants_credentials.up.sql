BEGIN;

CREATE TABLE tenant (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    cuit text NOT NULL UNIQUE CHECK (cuit COLLATE "C" ~ '^[0-9]{11}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE fiscal_credential (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    tenant_id uuid NOT NULL REFERENCES tenant(id),
    arca_environment text NOT NULL CHECK (length(btrim(arca_environment)) > 0),
    crypto_environment text NOT NULL CHECK (crypto_environment COLLATE "C" ~ '^[a-z0-9-]{1,16}$'),
    state text NOT NULL CHECK (state IN ('active', 'disabled')),
    current_version bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, crypto_environment),
    CHECK (state <> 'active' OR current_version IS NOT NULL)
);

CREATE INDEX fiscal_credential_tenant_environment_idx
    ON fiscal_credential (tenant_id, arca_environment);

CREATE TABLE credential_dek (
    credential_id uuid NOT NULL,
    dek_version bigint NOT NULL CHECK (dek_version BETWEEN 1 AND 4294967295),
    crypto_environment text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (credential_id, dek_version),
    UNIQUE (credential_id, dek_version, crypto_environment),
    FOREIGN KEY (credential_id, crypto_environment)
        REFERENCES fiscal_credential (id, crypto_environment)
);

CREATE TABLE credential_version (
    credential_id uuid NOT NULL,
    version bigint NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
    dek_version bigint NOT NULL CHECK (dek_version BETWEEN 1 AND 4294967295),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) >= 16),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ctx_schema smallint NOT NULL CHECK (ctx_schema BETWEEN 0 AND 255),
    ctx_bytes bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('available', 'quarantined')),
    created_at timestamptz NOT NULL DEFAULT now(),
    state_changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (credential_id, version),
    FOREIGN KEY (credential_id, dek_version)
        REFERENCES credential_dek (credential_id, dek_version),
    UNIQUE (credential_id, dek_version, nonce)
);

ALTER TABLE fiscal_credential
    ADD CONSTRAINT fiscal_credential_current_version_fk
    FOREIGN KEY (id, current_version)
    REFERENCES credential_version (credential_id, version)
    DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION prevent_credential_environment_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.crypto_environment IS DISTINCT FROM OLD.crypto_environment THEN
        RAISE EXCEPTION 'credential crypto_environment is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER fiscal_credential_environment_immutable
    BEFORE UPDATE ON fiscal_credential
    FOR EACH ROW EXECUTE FUNCTION prevent_credential_environment_change();

CREATE FUNCTION protect_credential_version_history() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'credential versions cannot be deleted'
            USING ERRCODE = '23514';
    END IF;
    IF (NEW.credential_id, NEW.version, NEW.dek_version, NEW.ciphertext,
        NEW.nonce, NEW.ctx_schema, NEW.ctx_bytes, NEW.created_at)
       IS DISTINCT FROM
       (OLD.credential_id, OLD.version, OLD.dek_version, OLD.ciphertext,
        OLD.nonce, OLD.ctx_schema, OLD.ctx_bytes, OLD.created_at) THEN
        RAISE EXCEPTION 'credential version content is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER credential_version_history_immutable
    BEFORE UPDATE OR DELETE ON credential_version
    FOR EACH ROW EXECUTE FUNCTION protect_credential_version_history();

COMMIT;
