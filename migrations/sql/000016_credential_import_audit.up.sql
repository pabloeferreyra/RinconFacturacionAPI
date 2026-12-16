BEGIN;

ALTER TABLE api_audit_event
    ADD COLUMN fiscal_credential_id uuid,
    ADD COLUMN arca_environment text;

ALTER TABLE api_audit_event
    DROP CONSTRAINT api_audit_event_event_type_check,
    ADD CONSTRAINT api_audit_event_event_type_check CHECK (event_type IN (
        'application_created', 'application_disabled', 'application_enabled',
        'tenant_disabled', 'tenant_enabled', 'api_key_issued', 'api_key_rotated',
        'api_key_revoked', 'api_key_auth_rejected', 'fiscal_credential_imported'
    ));

ALTER TABLE api_audit_event
    ADD CONSTRAINT api_audit_event_credential_environment_fkey
    FOREIGN KEY (fiscal_credential_id, tenant_id, arca_environment)
    REFERENCES fiscal_credential (id, tenant_id, arca_environment),
    ADD CONSTRAINT api_audit_event_credential_environment_check CHECK (
        fiscal_credential_id IS NULL
        OR (tenant_id IS NOT NULL AND arca_environment IS NOT NULL)
    ),
    ADD CONSTRAINT api_audit_event_credential_import_check CHECK (
        event_type <> 'fiscal_credential_imported'
        OR (fiscal_credential_id IS NOT NULL
            AND tenant_id IS NOT NULL
            AND arca_environment IS NOT NULL
            AND actor_id IS NOT NULL
            AND result = 'success')
    );

CREATE INDEX api_audit_event_credential_idx
    ON api_audit_event (fiscal_credential_id, occurred_at)
    WHERE fiscal_credential_id IS NOT NULL;

COMMIT;
