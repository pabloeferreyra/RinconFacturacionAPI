BEGIN;

LOCK TABLE invoice_operation, issuance_attempt, mk_usage_lease IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM issuance_attempt
        WHERE processing_lease_id IS NOT NULL
           OR operation_fence_generation IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'cannot roll back issuance processing constraints while attempt lease provenance exists';
    END IF;
END;
$$;

ALTER TABLE issuance_attempt DROP CONSTRAINT issuance_attempt_lease_fk;
ALTER TABLE issuance_attempt DROP CONSTRAINT issuance_attempt_lease_fence_check;
ALTER TABLE issuance_attempt DROP COLUMN operation_fence_generation;
ALTER TABLE issuance_attempt DROP COLUMN processing_lease_id;

DROP INDEX mk_usage_lease_one_processing_idx;

DROP TRIGGER invoice_operation_fence_monotonic ON invoice_operation;
DROP FUNCTION enforce_invoice_operation_fence();

COMMIT;
