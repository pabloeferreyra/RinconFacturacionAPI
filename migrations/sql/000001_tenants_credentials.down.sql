BEGIN;

LOCK TABLE tenant, fiscal_credential, credential_dek, credential_version IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM tenant)
       OR EXISTS (SELECT 1 FROM fiscal_credential)
       OR EXISTS (SELECT 1 FROM credential_dek)
       OR EXISTS (SELECT 1 FROM credential_version) THEN
        RAISE EXCEPTION 'cannot roll back tenants and credentials while data exists';
    END IF;
END;
$$;

ALTER TABLE fiscal_credential DROP CONSTRAINT fiscal_credential_current_version_fk;
DROP TABLE credential_version;
DROP TABLE credential_dek;
DROP TABLE fiscal_credential;
DROP TABLE tenant;
DROP FUNCTION protect_credential_version_history();
DROP FUNCTION prevent_credential_environment_change();

COMMIT;
