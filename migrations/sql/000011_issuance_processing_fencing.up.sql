BEGIN;

LOCK TABLE mk_usage_lease IN SHARE ROW EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM mk_usage_lease
        WHERE state IN ('open', 'stalled')
          AND operation_fence_generation IS NOT NULL
        GROUP BY operation_id
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'cannot create mk_usage_lease_one_processing_idx: multiple active processing leases exist for one operation'
            USING ERRCODE = '23505';
    END IF;
END;
$$;

CREATE FUNCTION enforce_invoice_operation_fence() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.fence_generation < OLD.fence_generation THEN
        RAISE EXCEPTION 'operation fence generation cannot decrease' USING ERRCODE = '23514';
    END IF;
    IF NEW.state = 'processing' AND OLD.state IS DISTINCT FROM 'processing'
       AND NEW.fence_generation <= OLD.fence_generation THEN
        RAISE EXCEPTION 'processing requires a new fence generation' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER invoice_operation_fence_monotonic
    BEFORE UPDATE OF fence_generation, state ON invoice_operation
    FOR EACH ROW EXECUTE FUNCTION enforce_invoice_operation_fence();

CREATE UNIQUE INDEX mk_usage_lease_one_processing_idx
    ON mk_usage_lease (operation_id)
    WHERE state IN ('open', 'stalled')
      AND operation_fence_generation IS NOT NULL;

ALTER TABLE issuance_attempt
    ADD COLUMN processing_lease_id uuid,
    ADD COLUMN operation_fence_generation bigint;

ALTER TABLE issuance_attempt
    ADD CONSTRAINT issuance_attempt_lease_fence_check
        CHECK ((processing_lease_id IS NULL) = (operation_fence_generation IS NULL));

ALTER TABLE issuance_attempt
    ADD CONSTRAINT issuance_attempt_lease_fk
        FOREIGN KEY (processing_lease_id, operation_id, operation_fence_generation)
        REFERENCES mk_usage_lease (id, operation_id, operation_fence_generation);

COMMIT;
