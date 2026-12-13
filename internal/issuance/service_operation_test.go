package issuance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func newCreateOperationCommand(key string, hashByte byte) CreateOperationCommand {
	return CreateOperationCommand{
		TenantID:           issuanceTestID(1, 1),
		ApplicationID:      issuanceTestID(2, 1),
		FiscalCredentialID: issuanceTestID(3, 3),
		ARCAEnvironment:    ARCAEnvironmentSandbox,
		IdempotencyKey:     key,
		RequestHash:        bytes.Repeat([]byte{hashByte}, 32),
		RequestPayload:     json.RawMessage(`{"amount": 10.00}`),
		CbteType:           1,
		PosNumber:          1,
		IssuerCUIT:         "20123456789",
		IssueDate:          testDate,
	}
}

func countIssuanceOperations(t *testing.T, ctx context.Context, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invoice_operation`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func countIssuanceAttempts(t *testing.T, ctx context.Context, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM issuance_attempt`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestCreateOperationServiceCreatesPending(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	command := newCreateOperationCommand("create-pending", 0x11)
	operation, err := service.CreateOperation(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	if operation.ID == "" ||
		operation.TenantID != command.TenantID ||
		operation.ApplicationID != command.ApplicationID ||
		operation.FiscalCredentialID != command.FiscalCredentialID ||
		operation.ARCAEnvironment != command.ARCAEnvironment ||
		operation.IdempotencyKey != command.IdempotencyKey ||
		operation.CbteType != command.CbteType ||
		operation.PosNumber != command.PosNumber ||
		operation.State != OperationPending ||
		operation.FenceGeneration != 0 {
		t.Fatalf("unexpected operation: %+v", operation)
	}
	if !bytes.Equal(operation.RequestHash, command.RequestHash) {
		t.Fatal("request hash mismatch")
	}
	assertJSONEqual(t, operation.RequestPayload, command.RequestPayload)
	if operation.CreatedAt.IsZero() || operation.UpdatedAt.IsZero() {
		t.Fatal("created operation has no timestamps")
	}
	if operation.ProcessingLeaseID != nil || operation.ProcessingFenceGeneration != nil ||
		operation.StartedProcessingAt != nil || operation.FinishedAt != nil {
		t.Fatalf("created operation has processing fields: %+v", operation)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count = %d; want 1", count)
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}

func TestCreateOperationServiceReusesIdempotentOperation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	command := newCreateOperationCommand("reuse-key", 0x12)
	first, err := service.CreateOperation(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.CreateOperation(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("reused operation changed: first=%+v second=%+v", first, second)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count = %d; want 1", count)
	}

	if _, err := pool.Exec(ctx, `UPDATE fiscal_credential SET state = 'disabled', updated_at = now()
		WHERE id = $1::uuid`, command.FiscalCredentialID); err != nil {
		t.Fatal(err)
	}
	third, err := service.CreateOperation(ctx, command)
	if err != nil {
		t.Fatalf("replay with disabled credential: %v", err)
	}
	if !reflect.DeepEqual(first, third) {
		t.Fatalf("replay with disabled credential changed operation: %+v", third)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count after replay = %d; want 1", count)
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}

func TestCreateOperationServiceConflictsOnDifferentHash(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	command := newCreateOperationCommand("hash-conflict", 0x13)
	created, err := service.CreateOperation(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	changed := command
	changed.RequestHash = bytes.Repeat([]byte{0x14}, 32)
	_, err = service.CreateOperation(ctx, changed)
	assertRepoError(t, err, ErrIdempotencyConflict)

	repository := NewOperationRepository()
	tx := beginTestTx(t, ctx, pool)
	stored, err := repository.GetByIdempotencyKey(ctx, tx, command.TenantID, command.ApplicationID, command.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	rollbackTestTx(t, ctx, tx)
	if stored.ID != created.ID || !bytes.Equal(stored.RequestHash, command.RequestHash) {
		t.Fatalf("stored operation changed: %+v", stored)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count = %d; want 1", count)
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}

func TestCreateOperationServiceScopeIsolation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	base := newCreateOperationCommand("scope-key", 0x15)
	first, err := service.CreateOperation(ctx, base)
	if err != nil {
		t.Fatal(err)
	}

	tenantTwo := base
	tenantTwo.TenantID = issuanceTestID(1, 2)
	tenantTwo.ApplicationID = issuanceTestID(2, 2)
	tenantTwo.FiscalCredentialID = issuanceTestID(3, 4)
	second, err := service.CreateOperation(ctx, tenantTwo)
	if err != nil {
		t.Fatal(err)
	}

	applicationTwo := base
	applicationTwo.ApplicationID = issuanceTestID(2, 3)
	third, err := service.CreateOperation(ctx, applicationTwo)
	if err != nil {
		t.Fatal(err)
	}

	if first.ID == second.ID || first.ID == third.ID || second.ID == third.ID {
		t.Fatalf("scope isolation returned duplicate ids: %s %s %s", first.ID, second.ID, third.ID)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 3 {
		t.Fatalf("operation count = %d; want 3", count)
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}

func TestCreateOperationServiceCredentialValidation(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	tests := []struct {
		name   string
		mutate func(*CreateOperationCommand)
	}{
		{"missing", func(command *CreateOperationCommand) {
			command.FiscalCredentialID = issuanceTestID(3, 99)
		}},
		{"other tenant", func(command *CreateOperationCommand) {
			command.FiscalCredentialID = issuanceTestID(3, 4)
		}},
		{"wrong environment", func(command *CreateOperationCommand) {
			command.ARCAEnvironment = ARCAEnvironmentProduction
		}},
		{"disabled", func(command *CreateOperationCommand) {
			command.FiscalCredentialID = issuanceTestID(3, 1)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			command := newCreateOperationCommand("credential-"+tt.name, 0x16)
			tt.mutate(&command)
			_, err := service.CreateOperation(ctx, command)
			assertRepoError(t, err, ErrInvalidFiscalCredential)
			if count := countIssuanceOperations(t, ctx, pool); count != 0 {
				t.Fatalf("operation count = %d; want 0", count)
			}
			if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
				t.Fatalf("attempt count = %d; want 0", count)
			}
		})
	}
}

func TestCreateOperationServiceConcurrentSameHash(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)
	command := newCreateOperationCommand("concurrent-same", 0x17)

	results := make([]struct {
		operation Operation
		err       error
	}, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			results[index].operation, results[index].err = service.CreateOperation(ctx, command)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, result := range results {
		if result.err != nil {
			t.Fatalf("request %d failed: %v", i, result.err)
		}
	}
	if results[0].operation.ID != results[1].operation.ID {
		t.Fatalf("concurrent operations differ: %s %s", results[0].operation.ID, results[1].operation.ID)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count = %d; want 1", count)
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}

func TestCreateOperationServiceConcurrentDifferentHash(t *testing.T) {
	ctx, pool := setupIssuanceRepositoryIntegration(t)
	service := NewCreateOperationService(pool)

	commands := [2]CreateOperationCommand{
		newCreateOperationCommand("concurrent-different", 0x18),
		newCreateOperationCommand("concurrent-different", 0x19),
	}
	results := make([]struct {
		operation Operation
		hash      []byte
		err       error
	}, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			results[index].operation, results[index].err = service.CreateOperation(ctx, commands[index])
			results[index].hash = commands[index].RequestHash
		}(i)
	}
	close(start)
	wg.Wait()

	successes := 0
	conflicts := 0
	var winner struct {
		operation Operation
		hash      []byte
	}
	for i, result := range results {
		switch {
		case result.err == nil:
			successes++
			winner.operation = result.operation
			winner.hash = result.hash
		case errors.Is(result.err, ErrIdempotencyConflict):
			conflicts++
		default:
			t.Fatalf("request %d error = %v", i, result.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d; want 1 and 1", successes, conflicts)
	}
	if count := countIssuanceOperations(t, ctx, pool); count != 1 {
		t.Fatalf("operation count = %d; want 1", count)
	}
	if !bytes.Equal(winner.operation.RequestHash, winner.hash) {
		t.Fatal("winning operation has a different hash")
	}
	if count := countIssuanceAttempts(t, ctx, pool); count != 0 {
		t.Fatalf("attempt count = %d; want 0", count)
	}
}
