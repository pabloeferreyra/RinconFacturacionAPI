BEGIN;

DROP TRIGGER IF EXISTS operator_session_immutable ON operator_session;
DROP FUNCTION IF EXISTS protect_operator_session_immutable();
DROP TRIGGER IF EXISTS operator_audit_event_immutable ON operator_audit_event;
DROP FUNCTION IF EXISTS prevent_operator_audit_event_change();

DROP TABLE IF EXISTS operator_audit_event;
DROP TABLE IF EXISTS operator_login_throttle;
DROP TABLE IF EXISTS operator_session;
DROP TABLE IF EXISTS operator;

COMMIT;
