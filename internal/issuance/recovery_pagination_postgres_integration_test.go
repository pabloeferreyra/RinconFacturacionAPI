package issuance

import (
	"testing"
	"time"
)

func TestPostgresRecoveryPaginationProgress(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	seedLeaseMK(t, ctx, pool, 1, "active", 5)
	worker := seedLeaseWorker(t, ctx, pool, 1)
	seedLeaseAccess(t, ctx, pool, worker, 1, "active")
	seedLeaseWrapper(t, ctx, pool, issuanceTestID(3, 3), 1, 0x01)

	// Create 101 expired leases.
	for i := 0; i < 101; i++ {
		op := leaseTestOperation(issuanceTestID(4, 300+i), "recovery-page")
		op.PosNumber = 2
		createLeaseOperation(t, ctx, pool, op)
		// acquire lease
		acquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx, newLeaseCommand(op.ID, AttemptIssuance, worker))
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		// expire heartbeat
		expireProcessingLease(t, ctx, pool, acquired.LeaseID)
	}

	// First page
	page1, err := NewLeaseRepository().ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 100 {
		t.Fatalf("page1 = %d; want 100", len(page1))
	}
	cursor := &ExpiredLeaseCursor{HeartbeatAt: page1[len(page1)-1].HeartbeatAt, LeaseID: page1[len(page1)-1].ID}

	// Second page
	page2, err := NewLeaseRepository().ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100, Cursor: cursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 {
		t.Fatalf("page2 = %d; want 1", len(page2))
	}

	// A fresh heartbeat lease must not be included.
	freshOp := leaseTestOperation(issuanceTestID(4, 500), "recovery-fresh")
	freshOp.PosNumber = 3
	createLeaseOperation(t, ctx, pool, freshOp)
	freshAcquired, err := NewAcquireLeaseService(pool).AcquireLease(ctx, newLeaseCommand(freshOp.ID, AttemptIssuance, worker))
	if err != nil {
		t.Fatal(err)
	}
	// heartbeat is fresh, should not appear
	all, err := NewLeaseRepository().ListExpired(ctx, pool, ExpiredLeaseRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.ID == freshAcquired.LeaseID {
			t.Fatal("fresh lease appeared in expired list")
		}
	}
	_ = time.Second
}
