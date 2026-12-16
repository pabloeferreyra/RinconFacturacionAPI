package unlock

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credentialstore"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
)

const (
	testTenant      = "11111111-1111-4111-8111-111111111111"
	testCredential  = "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b"
	testOperation   = "22222222-2222-4222-8222-222222222222"
	testLease       = "33333333-3333-4333-8333-333333333333"
	testAttempt     = "44444444-4444-4444-8444-444444444444"
	testWorker      = "55555555-5555-4555-8555-555555555555"
	testEpoch       = "66666666-6666-4666-8666-666666666666"
	testEnvironment = "prod"
	testIssuer      = "20123456789"
	testOperator    = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

type fakeGuard struct {
	calls int
	fail  int
	err   error
}

func (g *fakeGuard) Check(context.Context, issuance.CryptoUseRequest) error {
	g.calls++
	if g.fail > 0 && g.calls == g.fail {
		if g.err != nil {
			return g.err
		}
		return issuance.ErrLeaseExpired
	}
	return nil
}

type fakeKeys struct {
	mk    []byte
	calls int
	err   error
}

func (k *fakeKeys) Environment() string { return testEnvironment }

func (k *fakeKeys) WithKey(_ uint32, fn func([]byte) error) error {
	k.calls++
	if k.err != nil {
		return k.err
	}
	return fn(append([]byte(nil), k.mk...))
}

type fakeStore struct {
	content      credentialstore.Content
	wrapper      credentialstore.Wrapper
	wrapperState string
	contentErr   error
	wrapperErr   error
	stateErr     error
	contentState string
	quarantineV  int
	quarantineW  int
}

func (s *fakeStore) ReadContent(context.Context, credentialstore.ContentKey) (credentialstore.Content, error) {
	return s.content, s.contentErr
}

func (s *fakeStore) ReadWrapper(context.Context, credentialstore.WrapperKey) (credentialstore.Wrapper, error) {
	if s.wrapperErr != nil {
		return credentialstore.Wrapper{}, s.wrapperErr
	}
	return s.wrapper, nil
}

func (s *fakeStore) WrapperState(context.Context, credentialstore.WrapperKey) (string, error) {
	return s.wrapperState, s.stateErr
}

func (s *fakeStore) ContentState(context.Context, credentialstore.ContentKey) (string, error) {
	if s.contentState != "" {
		return s.contentState, nil
	}
	return s.content.State, nil
}

func (s *fakeStore) QuarantineVersion(context.Context, string, int64) error {
	s.quarantineV++
	return nil
}

func (s *fakeStore) QuarantineWrapper(context.Context, int64) error {
	s.quarantineW++
	return nil
}

var (
	fixtureOnce sync.Once
	fixture     testFixture
	fixtureErr  error
)

type testFixture struct {
	plaintext      []byte
	dek            []byte
	mk             []byte
	salt           []byte
	contentNonce   []byte
	wrapNonce      []byte
	contentCipher  []byte
	wrappedDEK     []byte
	contentContext []byte
	wrapperContext []byte
}

func buildFixture(t *testing.T) testFixture {
	t.Helper()
	fixtureOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fixtureErr = err
			return
		}
		now := time.Now()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{SerialNumber: "CUIT" + testIssuer},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			fixtureErr = err
			return
		}
		privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			fixtureErr = err
			return
		}
		material, err := credential.Import(certificateDER, privateKeyDER,
			credential.Expected{IssuerCUIT: testIssuer}, credential.Options{})
		if err != nil {
			fixtureErr = err
			return
		}
		plaintext, err := material.Encode()
		material.Destroy()
		if err != nil {
			fixtureErr = err
			return
		}
		dek := bytes.Repeat([]byte{0x31}, keyring.KeySize)
		mk := bytes.Repeat([]byte{0x41}, keyring.KeySize)
		salt := bytes.Repeat([]byte{0x51}, keyring.SaltSize)
		contentNonce := bytes.Repeat([]byte{0x61}, keyring.NonceSize)
		wrapNonce := bytes.Repeat([]byte{0x71}, keyring.NonceSize)
		contentContext, err := keyring.CredentialContentContext(testEnvironment, testCredential, 1)
		if err != nil {
			fixtureErr = err
			return
		}
		wrapperContext, err := keyring.DEKWrapContext(testEnvironment, testCredential, 1, 1)
		if err != nil {
			fixtureErr = err
			return
		}
		kekContext, err := keyring.KEKContext(testEnvironment, 1)
		if err != nil {
			fixtureErr = err
			return
		}
		kek, err := keyring.DeriveKEK(mk, salt, kekContext)
		if err != nil {
			fixtureErr = err
			return
		}
		wrapAAD, err := keyring.AAD(wrapperContext, testTenant)
		if err != nil {
			fixtureErr = err
			return
		}
		wrappedDEK, err := keyring.Seal(kek, wrapNonce, dek, wrapAAD)
		if err != nil {
			fixtureErr = err
			return
		}
		contentAAD, err := keyring.AAD(contentContext, testTenant)
		if err != nil {
			fixtureErr = err
			return
		}
		contentCipher, err := keyring.Seal(dek, contentNonce, plaintext, contentAAD)
		if err != nil {
			fixtureErr = err
			return
		}
		fixture = testFixture{
			plaintext:      plaintext,
			dek:            dek,
			mk:             mk,
			salt:           salt,
			contentNonce:   contentNonce,
			wrapNonce:      wrapNonce,
			contentCipher:  contentCipher,
			wrappedDEK:     wrappedDEK,
			contentContext: contentContext,
			wrapperContext: wrapperContext,
		}
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func admitted() Admitted {
	return Admitted{
		OperationID:              testOperation,
		TenantID:                 testTenant,
		CredentialID:             testCredential,
		CredentialVersion:        1,
		DEKVersion:               1,
		MKVersion:                1,
		CryptoEnvironment:        testEnvironment,
		OperationFenceGeneration: 1,
		LeaseID:                  testLease,
		AttemptID:                testAttempt,
		WorkerInstanceID:         testWorker,
		WorkerID:                 "worker-1",
		ProcessEpoch:             testEpoch,
		IssuerCUIT:               testIssuer,
	}
}

func validStore(t *testing.T) *fakeStore {
	t.Helper()
	f := buildFixture(t)
	return &fakeStore{
		content: credentialstore.Content{
			TenantID:          testTenant,
			CredentialID:      testCredential,
			CredentialVersion: 1,
			DEKVersion:        1,
			CryptoEnvironment: testEnvironment,
			DEKEnvironment:    testEnvironment,
			Ciphertext:        append([]byte(nil), f.contentCipher...),
			Nonce:             append([]byte(nil), f.contentNonce...),
			ContextSchema:     1,
			Context:           append([]byte(nil), f.contentContext...),
			State:             "available",
		},
		wrapper: credentialstore.Wrapper{
			ID:                7,
			CredentialID:      testCredential,
			DEKVersion:        1,
			MKVersion:         1,
			CryptoEnvironment: testEnvironment,
			WrappedDEK:        append([]byte(nil), f.wrappedDEK...),
			Nonce:             append([]byte(nil), f.wrapNonce...),
			ContextSchema:     1,
			Context:           append([]byte(nil), f.wrapperContext...),
			Salt:              append([]byte(nil), f.salt...),
			State:             "active",
		},
		wrapperState: "active",
	}
}

func TestUnlockSuccess(t *testing.T) {
	f := buildFixture(t)
	store := validStore(t)
	guard := &fakeGuard{}
	keys := &fakeKeys{mk: f.mk}
	service := NewWith(store, guard, keys)

	material, err := service.Unlock(context.Background(), admitted())
	if err != nil {
		t.Fatal(err)
	}
	defer material.Destroy()
	if material.Certificate() == nil {
		t.Fatal("material has no certificate")
	}
	if guard.calls != 4 || keys.calls != 1 {
		t.Fatalf("guards = %d, key uses = %d; want 4 and 1", guard.calls, keys.calls)
	}
	if store.quarantineV != 0 || store.quarantineW != 0 {
		t.Fatal("successful unlock quarantined material")
	}
}

func TestUnlockFailsWhenOwnershipIsLostBeforeMK(t *testing.T) {
	f := buildFixture(t)
	store := validStore(t)
	guard := &fakeGuard{fail: 2}
	keys := &fakeKeys{mk: f.mk}
	service := NewWith(store, guard, keys)

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, issuance.ErrLeaseExpired) {
		t.Fatalf("error = %v", err)
	}
	if keys.calls != 0 {
		t.Fatalf("MK was used after ownership loss: %d", keys.calls)
	}
}

func TestUnlockRejectsWrongMKAndQuarantinesWrapper(t *testing.T) {
	store := validStore(t)
	guard := &fakeGuard{}
	keys := &fakeKeys{mk: bytes.Repeat([]byte{0x42}, keyring.KeySize)}
	service := NewWith(store, guard, keys)

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("error = %v", err)
	}
	if store.quarantineW != 1 || store.quarantineV != 0 {
		t.Fatalf("quarantines = %d/%d", store.quarantineV, store.quarantineW)
	}
}

func TestUnlockRejectsTamperedContentAndQuarantinesVersion(t *testing.T) {
	store := validStore(t)
	store.content.Ciphertext[len(store.content.Ciphertext)-1] ^= 1
	guard := &fakeGuard{}
	service := NewWith(store, guard, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("error = %v", err)
	}
	if store.quarantineV != 1 {
		t.Fatalf("version quarantines = %d", store.quarantineV)
	}
}

func TestUnlockRejectsWrongTenantWithoutQuarantine(t *testing.T) {
	store := validStore(t)
	guard := &fakeGuard{}
	service := NewWith(store, guard, &fakeKeys{mk: buildFixture(t).mk})
	value := admitted()
	value.TenantID = "99999999-9999-4999-8999-999999999999"

	_, err := service.Unlock(context.Background(), value)
	if !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("error = %v", err)
	}
	if store.quarantineV != 0 || store.quarantineW != 0 {
		t.Fatal("wrong tenant quarantined material")
	}
}

func TestUnlockRejectsQuarantinedVersion(t *testing.T) {
	store := validStore(t)
	store.content.State = "quarantined"
	service := NewWith(store, &fakeGuard{}, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrCredentialQuarantined) {
		t.Fatalf("error = %v", err)
	}
}

func TestUnlockRejectsContextMismatch(t *testing.T) {
	store := validStore(t)
	store.content.Context = append([]byte(nil), store.content.Context...)
	store.content.Context[0] = 0x02
	service := NewWith(store, &fakeGuard{}, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("error = %v", err)
	}
	if store.quarantineV != 1 {
		t.Fatalf("version quarantines = %d", store.quarantineV)
	}
}

func TestUnlockRejectsWrapperWithNoSalt(t *testing.T) {
	store := validStore(t)
	store.wrapperErr = credentialstore.ErrWrapperSaltMissing
	service := NewWith(store, &fakeGuard{}, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, credentialstore.ErrWrapperSaltMissing) {
		t.Fatalf("error = %v", err)
	}
}

func TestUnlockRejectsVersionQuarantinedBeforePlaintext(t *testing.T) {
	store := validStore(t)
	store.contentState = "quarantined"
	service := NewWith(store, &fakeGuard{}, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrCredentialQuarantined) {
		t.Fatalf("error = %v", err)
	}
}

func TestUnlockRejectsWrapperStateBeforePlaintext(t *testing.T) {
	store := validStore(t)
	store.wrapperState = "purged"
	service := NewWith(store, &fakeGuard{}, &fakeKeys{mk: buildFixture(t).mk})

	_, err := service.Unlock(context.Background(), admitted())
	if !errors.Is(err, ErrWrapperUnavailable) {
		t.Fatalf("error = %v", err)
	}
}

func TestReauthorizeRequiresCurrentLease(t *testing.T) {
	store := validStore(t)
	guard := &fakeGuard{}
	service := NewWith(store, guard, &fakeKeys{mk: buildFixture(t).mk})
	if err := service.Reauthorize(context.Background(), admitted()); err != nil {
		t.Fatal(err)
	}
	guard.calls = 0
	guard.err = issuance.ErrLeaseExpired
	guard.fail = 1
	if err := service.Reauthorize(context.Background(), admitted()); !errors.Is(err, issuance.ErrLeaseExpired) {
		t.Fatalf("error = %v", err)
	}
}
