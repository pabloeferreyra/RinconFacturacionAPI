BEGIN;

ALTER TABLE dek_wrapper ADD COLUMN salt bytea;

ALTER TABLE dek_wrapper
    ADD CONSTRAINT dek_wrapper_salt_length_check
    CHECK (salt IS NULL OR octet_length(salt) = 32);

CREATE FUNCTION check_dek_wrapper_salt_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.salt IS NULL OR octet_length(NEW.salt) <> 32 THEN
        RAISE EXCEPTION 'new DEK wrapper requires a 32-byte salt' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dek_wrapper_salt_insert_check
    BEFORE INSERT ON dek_wrapper
    FOR EACH ROW EXECUTE FUNCTION check_dek_wrapper_salt_insert();

CREATE FUNCTION prevent_dek_wrapper_salt_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.salt IS DISTINCT FROM OLD.salt THEN
        RAISE EXCEPTION 'DEK wrapper salt is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dek_wrapper_salt_immutable
    BEFORE UPDATE ON dek_wrapper
    FOR EACH ROW EXECUTE FUNCTION prevent_dek_wrapper_salt_change();

COMMIT;
