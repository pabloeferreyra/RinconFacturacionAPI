BEGIN;

LOCK TABLE api_audit_event, api_key, application, tenant IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM api_audit_event) OR EXISTS (SELECT 1 FROM api_key)
       OR EXISTS (SELECT 1 FROM application) THEN
        RAISE EXCEPTION 'cannot roll back applications and API keys while data exists';
    END IF;
    IF EXISTS (SELECT 1 FROM tenant WHERE state <> 'active' OR disabled_at IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot roll back tenant state while a tenant is disabled or has disabled_at set';
    END IF;
END;
$$;

DROP TABLE api_audit_event;
DROP TABLE api_key;
DROP TABLE application;
ALTER TABLE tenant DROP CONSTRAINT tenant_state_consistency;
ALTER TABLE tenant DROP COLUMN disabled_at;
ALTER TABLE tenant DROP COLUMN state;
DROP FUNCTION prevent_api_audit_event_change();
DROP FUNCTION check_api_key_insert();
DROP FUNCTION protect_api_key_history();
DROP FUNCTION prevent_api_key_delete();

COMMIT;
