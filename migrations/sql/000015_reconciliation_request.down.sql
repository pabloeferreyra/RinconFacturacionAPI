BEGIN;

ALTER TABLE operator_audit_event
    DROP CONSTRAINT IF EXISTS operator_audit_event_event_type_check;
ALTER TABLE operator_audit_event
    ADD CONSTRAINT operator_audit_event_event_type_check CHECK (event_type IN (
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
    ));

DROP TABLE IF EXISTS reconciliation_request;

COMMIT;