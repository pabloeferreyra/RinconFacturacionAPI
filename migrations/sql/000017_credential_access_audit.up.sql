BEGIN;

ALTER TABLE api_audit_event
    DROP CONSTRAINT api_audit_event_event_type_check,
    ADD CONSTRAINT api_audit_event_event_type_check CHECK (event_type IN (
        'application_created', 'application_disabled', 'application_enabled',
        'tenant_disabled', 'tenant_enabled', 'api_key_issued', 'api_key_rotated',
        'api_key_revoked', 'api_key_auth_rejected',
        'fiscal_credential_imported', 'fiscal_credential_accessed'
    )),
    ADD CONSTRAINT api_audit_event_credential_access_check CHECK (
        event_type <> 'fiscal_credential_accessed'
        OR (fiscal_credential_id IS NOT NULL
            AND tenant_id IS NOT NULL
            AND arca_environment IS NOT NULL
            AND actor_id IS NOT NULL
            AND result = 'success')
    );

COMMIT;
