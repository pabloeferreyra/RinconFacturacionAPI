package unlock

import (
	"errors"
	"testing"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
)

func administrativeRequest() CredentialUnlockRequest {
	return CredentialUnlockRequest{
		OperatorID:        testOperator,
		TenantID:          testTenant,
		CredentialID:      testCredential,
		IssuerCUIT:        testIssuer,
		ARCAEnvironment:   wsaa.ARCAEnvironmentSandbox,
		CryptoEnvironment: testEnvironment,
		CredentialVersion: 1,
		DEKVersion:        1,
		MKVersion:         1,
	}
}

func TestPostgresAdministrativeUnlockSuccess(t *testing.T) {
	it := setupUnlockIntegration(t)
	service := New(it.pool, it.provider)

	material, err := service.UnlockCredential(it.ctx, administrativeRequest())
	if err != nil {
		t.Fatalf("administrative unlock: %v", err)
	}
	defer material.Destroy()
	if material.Certificate() == nil {
		t.Fatal("missing certificate")
	}
}

func TestPostgresAdministrativeUnlockOperator(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.OperatorID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrOperatorUnavailable) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE operator SET state='disabled', disabled_at=now()
			WHERE id=$1::uuid`, testOperator); err != nil {
			t.Fatal(err)
		}
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, administrativeRequest()); !errors.Is(err, ErrOperatorDisabled) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPostgresAdministrativeUnlockTenantAndCredential(t *testing.T) {
	t.Run("tenant disabled", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE tenant SET state='disabled', disabled_at=now()
			WHERE id=$1::uuid`, testTenant); err != nil {
			t.Fatal(err)
		}
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, administrativeRequest()); !errors.Is(err, ErrTenantDisabled) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("credential disabled", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE fiscal_credential SET state='disabled'
			WHERE id=$1::uuid`, testCredential); err != nil {
			t.Fatal(err)
		}
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, administrativeRequest()); !errors.Is(err, ErrCredentialInactive) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("other tenant", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		otherTenant := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		if _, err := it.pool.Exec(it.ctx, `INSERT INTO tenant (id, cuit) VALUES ($1::uuid, '20999999999')`, otherTenant); err != nil {
			t.Fatal(err)
		}
		req := administrativeRequest()
		req.TenantID = otherTenant
		req.IssuerCUIT = "20999999999"
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrAdministrativeIdentityMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPostgresAdministrativeUnlockEnvironment(t *testing.T) {
	t.Run("ARCA environment", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.ARCAEnvironment = wsaa.ARCAEnvironmentProduction
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrARCAEnvironmentMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("crypto environment", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.CryptoEnvironment = "other"
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrEnvironmentMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPostgresAdministrativeUnlockMK(t *testing.T) {
	t.Run("inactive MK", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		if _, err := it.pool.Exec(it.ctx, `UPDATE mk_lifecycle SET state='retired', retired_at=now()
			WHERE crypto_environment=$1 AND mk_version=1`, testEnvironment); err != nil {
			t.Fatal(err)
		}
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, administrativeRequest()); !errors.Is(err, ErrMKUnavailable) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("wrong credential version", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.CredentialVersion = 2
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrAdministrativeVersionMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("wrong DEK version", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.DEKVersion = 2
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrAdministrativeVersionMismatch) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("wrong wrapper", func(t *testing.T) {
		it := setupUnlockIntegration(t)
		req := administrativeRequest()
		req.MKVersion = 2
		if _, err := New(it.pool, it.provider).UnlockCredential(it.ctx, req); !errors.Is(err, ErrWrapperUnavailable) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestPostgresAdministrativeUnlockConcurrentRevocation(t *testing.T) {
	it := setupUnlockIntegration(t)
	guard := NewAdministrativeGuardService(it.pool)
	authorization, err := guard.Authorize(it.ctx, administrativeRequest().administrative())
	if err != nil {
		t.Fatal(err)
	}
	defer authorization.Rollback(it.ctx)

	result := make(chan error, 1)
	go func() {
		_, err := it.pool.Exec(it.ctx, `UPDATE operator SET state='disabled', disabled_at=now()
			WHERE id=$1::uuid`, testOperator)
		result <- err
	}()

	select {
	case err := <-result:
		t.Fatalf("revocation completed while authorization was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	if err := authorization.Reauthorize(it.ctx); err != nil {
		t.Fatalf("reauthorize during held locks: %v", err)
	}
	if err := authorization.Commit(it.ctx); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("revocation after authorization: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not complete")
	}

	if _, err := guard.Authorize(it.ctx, administrativeRequest().administrative()); !errors.Is(err, ErrOperatorDisabled) {
		t.Fatalf("new authorization after revocation error = %v", err)
	}
}

func TestAdministrativeAuthorizationCannotAdmitIssuance(t *testing.T) {
	it := setupUnlockIntegration(t)
	service := New(it.pool, it.provider)
	_, err := service.Unlock(it.ctx, Admitted{
		TenantID:          testTenant,
		CredentialID:      testCredential,
		IssuerCUIT:        testIssuer,
		CryptoEnvironment: testEnvironment,
		CredentialVersion: 1,
		DEKVersion:        1,
		MKVersion:         1,
	})
	if !errors.Is(err, ErrInvalidAdmitted) {
		t.Fatalf("admin-only identity reached issuance unlock: %v", err)
	}
}

func TestPostgresAdministrativeReauthorizeDetectsRevocation(t *testing.T) {
	it := setupUnlockIntegration(t)
	guard := NewAdministrativeGuardService(it.pool)
	if err := guard.Reauthorize(it.ctx, administrativeRequest().administrative()); err != nil {
		t.Fatal(err)
	}
	if _, err := it.pool.Exec(it.ctx, `UPDATE operator SET state='disabled', disabled_at=now()
		WHERE id=$1::uuid`, testOperator); err != nil {
		t.Fatal(err)
	}
	if err := guard.Reauthorize(it.ctx, administrativeRequest().administrative()); !errors.Is(err, ErrOperatorDisabled) {
		t.Fatalf("error = %v", err)
	}
}
