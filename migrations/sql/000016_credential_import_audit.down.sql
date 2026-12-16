BEGIN;

DROP INDEX IF EXISTS api_audit_event_credential_idx;

DROP TRIGGER IF EXISTS api_audit_event_immutable ON api_audit_event;

DELETE FROM api_audit_event WHERE event_type = 'fiscal_credential_imported';

CREATE TRIGGER api_audit_event_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON api_audit_event
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_api_audit_event_change();

ALTER TABLE api_audit_event
    DROP CONSTRAINT api_audit_event_credential_import_check,
    DROP CONSTRAINT api_audit_event_credential_environment_check,
    DROP CONSTRAINT api_audit_event_credential_environment_fkey,
    DROP CONSTRAINT api_audit_event_event_type_check;

ALTER TABLE api_audit_event
    ADD CONSTRAINT api_audit_event_event_type_check CHECK (event_type IN (
        'application_created', 'application_disabled', 'application_enabled',
        'tenant_disabled', 'tenant_enabled', 'api_key_issued', 'api_key_rotated',
        'api_key_revoked', 'api_key_auth_rejected'
    ));

ALTER TABLE api_audit_event
    DROP COLUMN arca_environment,
    DROP COLUMN fiscal_credential_id;

COMMIT;
