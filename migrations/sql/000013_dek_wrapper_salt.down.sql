BEGIN;

DROP TRIGGER IF EXISTS dek_wrapper_salt_immutable ON dek_wrapper;
DROP FUNCTION IF EXISTS prevent_dek_wrapper_salt_change();
DROP TRIGGER IF EXISTS dek_wrapper_salt_insert_check ON dek_wrapper;
DROP FUNCTION IF EXISTS check_dek_wrapper_salt_insert();
ALTER TABLE dek_wrapper DROP CONSTRAINT IF EXISTS dek_wrapper_salt_length_check;
ALTER TABLE dek_wrapper DROP COLUMN IF EXISTS salt;

COMMIT;
