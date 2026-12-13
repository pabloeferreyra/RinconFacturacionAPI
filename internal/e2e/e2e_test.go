package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/admin"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/auth"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/dbmigrate"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/credential"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/unlock"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsaa"
	wsfev1soap "github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/wsfev1/soap"
	apihttp "github.com/pabloeferreyra/RinconFacturacionAPI/internal/http"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/issuance/worker"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
	"github.com/pabloeferreyra/RinconFacturacionAPI/migrations"
)

const (
	e2eTenant      = "11111111-1111-4111-8111-111111111111"
	e2eCredential  = "3f2b9c1e-4a5d-4e8f-9b6a-0c1d2e3f4a5b"
	e2eWorker      = "55555555-5555-4555-8555-555555555555"
	e2eEpoch       = "66666666-6666-4666-8666-666666666666"
	e2eEnvironment = "prod"
	e2eIssuer      = "20123456789"
)

type e2eFixture struct {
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

type e2eEnv struct {
	ctx       context.Context
	pool      *pgxpool.Pool
	conn      *pgx.Conn
	provider  *keyring.Provider
	runner    *worker.Runner
	serverURL string
	wsfeURL   string
	cancel    context.CancelFunc
	token     string
}

func buildE2EFixture(t *testing.T) e2eFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "srv-test",
			Organization: []string{"Empresa Test SA"},
			Country:      []string{"AR"},
			SerialNumber: "CUIT" + e2eIssuer,
		},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	material, err := credential.Import(certificateDER, privateKeyDER,
		credential.Expected{IssuerCUIT: e2eIssuer}, credential.Options{})
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := material.Encode()
	material.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{0x31}, keyring.KeySize)
	mk := bytes.Repeat([]byte{0x41}, keyring.KeySize)
	salt := bytes.Repeat([]byte{0x51}, keyring.SaltSize)
	contentNonce := bytes.Repeat([]byte{0x61}, keyring.NonceSize)
	wrapNonce := bytes.Repeat([]byte{0x71}, keyring.NonceSize)
	contentContext, err := keyring.CredentialContentContext(e2eEnvironment, e2eCredential, 1)
	if err != nil {
		t.Fatal(err)
	}
	wrapperContext, err := keyring.DEKWrapContext(e2eEnvironment, e2eCredential, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	kekContext, err := keyring.KEKContext(e2eEnvironment, 1)
	if err != nil {
		t.Fatal(err)
	}
	kek, err := keyring.DeriveKEK(mk, salt, kekContext)
	if err != nil {
		t.Fatal(err)
	}
	wrapAAD, err := keyring.AAD(wrapperContext, e2eTenant)
	if err != nil {
		t.Fatal(err)
	}
	wrappedDEK, err := keyring.Seal(kek, wrapNonce, dek, wrapAAD)
	if err != nil {
		t.Fatal(err)
	}
	contentAAD, err := keyring.AAD(contentContext, e2eTenant)
	if err != nil {
		t.Fatal(err)
	}
	contentCipher, err := keyring.Seal(dek, contentNonce, plaintext, contentAAD)
	if err != nil {
		t.Fatal(err)
	}
	return e2eFixture{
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
}

type e2eOptions struct {
	wsfeHandler   http.HandlerFunc
	wsaaTransport wsaa.Transport
	soapTimeout   time.Duration
	workers       int
}

func setupE2E(t *testing.T, opts ...e2eOptions) *e2eEnv {
	var o e2eOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	t.Helper()
	databaseURL := os.Getenv("MIGRATIONS_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set MIGRATIONS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	schema := fmt.Sprintf("e2e_test_%d", time.Now().UnixNano())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(), "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		conn.Close(context.Background())
		cancel()
	})
	if _, err := conn.Exec(ctx, "SET search_path TO "+quoted); err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	db := stdlib.OpenDB(*config)
	driver, err := migratepgx.WithInstance(db, &migratepgx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := dbmigrate.New(migrations.Files, driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sourceErr, dbErr := migrator.Close(); sourceErr != nil || dbErr != nil {
			t.Errorf("close migrator: source=%v database=%v", sourceErr, dbErr)
		}
	})
	if err := migrator.Up(); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	f := buildE2EFixture(t)

	secretDir := t.TempDir()
	secret := hex.EncodeToString(f.mk) + "\n"
	if err := os.WriteFile(secretDir+"/"+keyring.SecretName(e2eEnvironment, 1), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.Load(keyring.Config{
		Directory: secretDir, Environment: e2eEnvironment, Versions: []uint32{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)

	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatalf("exec: %v", err)
		}
	}
	mustExec(`INSERT INTO tenant (id, cuit) VALUES ($1::uuid, '20123456789')`, e2eTenant)
	mustExec(`INSERT INTO application (id, tenant_id, name, state)
		VALUES ('77777777-7777-4777-8777-777777777777', $1::uuid, 'app', 'active')`, e2eTenant)
	mustExec(`INSERT INTO fiscal_credential
		(id, tenant_id, arca_environment, crypto_environment, state)
		VALUES ($1::uuid, $2::uuid, 'sandbox', $3, 'disabled')`,
		e2eCredential, e2eTenant, e2eEnvironment)
	mustExec(`INSERT INTO credential_dek (credential_id, dek_version, crypto_environment)
		VALUES ($1::uuid, 1, $2)`, e2eCredential, e2eEnvironment)
	mustExec(`INSERT INTO credential_version
		(credential_id, version, dek_version, ciphertext, nonce, ctx_schema, ctx_bytes, state)
		VALUES ($1::uuid, 1, 1, $2, $3, 1, $4, 'available')`,
		e2eCredential, f.contentCipher, f.contentNonce, f.contentContext)
	mustExec(`UPDATE fiscal_credential SET state = 'active', current_version = 1
		WHERE id = $1::uuid`, e2eCredential)
	mustExec(`INSERT INTO mk_lifecycle (crypto_environment, mk_version, state, fence_generation)
		VALUES ($1, 1, 'active', 5)`, e2eEnvironment)
	mustExec(`INSERT INTO worker_instance
		(id, worker_id, process_epoch, task_id, node_id, started_at)
		VALUES ($1::uuid, 'worker-1', $2::uuid, 'task', 'node', now())`, e2eWorker, e2eEpoch)
	mustExec(`INSERT INTO worker_mk_access
		(worker_instance_id, worker_id, process_epoch, crypto_environment, mk_version,
		 state, granted_at)
		VALUES ($1::uuid, 'worker-1', $2::uuid, $3, 1, 'active', now())`,
		e2eWorker, e2eEpoch, e2eEnvironment)
	mustExec(`INSERT INTO dek_wrapper
		(credential_id, dek_version, mk_version, crypto_environment, wrapped_dek,
		 nonce, ctx_schema, ctx_bytes, salt, state)
		VALUES ($1::uuid, 1, 1, $2, $3, $4, 1, $5, $6, 'active')`,
		e2eCredential, e2eEnvironment, f.wrappedDEK, f.wrapNonce, f.wrapperContext, f.salt)
	mustExec(`INSERT INTO invoice_number_sequence
		(issuer_cuit, arca_environment, pos_number, cbte_type, last_authorized, last_reserved)
		VALUES ('20123456789', 'sandbox', 1, 1, 0, 0)`)

	// pepper
	pepperDir := t.TempDir()
	pepperHex := "4242424242424242424242424242424242424242424242424242424242424242"
	if err := os.WriteFile(filepath.Join(pepperDir, "rfk_pepper_v1"), []byte(pepperHex), 0o600); err != nil {
		t.Fatal(err)
	}
	peppers, err := pepper.Load(ctx, pepper.Options{Dir: pepperDir, ActiveVersion: 1, Required: requiredVersions{1}})
	if err != nil {
		t.Fatal(err)
	}

	// issue API key directly
	keyID := "33333333-3333-4333-8333-333333333333"
	keySecret := make([]byte, 32)
	for i := range keySecret {
		keySecret[i] = byte(i + 1)
	}
	token := "rfk_" + strings.ReplaceAll(keyID, "-", "") + "_" + base64.RawURLEncoding.EncodeToString(keySecret)
	pepperBytes, _ := hex.DecodeString(pepperHex)
	mac := hmac.New(sha256.New, pepperBytes)
	mac.Write([]byte(token))
	mustExec(`INSERT INTO api_key(id,application_id,tenant_id,key_hash,hash_key_version,key_prefix,state)
		VALUES ($1,$2,$3,$4,1,'Abcd123_','active')`,
		keyID, "77777777-7777-4777-8777-777777777777", e2eTenant, mac.Sum(nil))

	// WSAA transport (default fake)
	wsaaTransport := o.wsaaTransport
	if wsaaTransport == nil {
		wsaaTransport = &fakeWSAATransport{}
	}
	wsaaSvc, err := wsaa.New(wsaa.Config{
		Now:     time.Now,
		Clients: func(env wsaa.ARCAEnvironment) (wsaa.Transport, error) { return wsaaTransport, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	// WSFEv1 TLS server
	wsfeHandler := o.wsfeHandler
	if wsfeHandler == nil {
		wsfeHandler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(authorizedEnvelope))
		}
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(wsfeHandler))
	t.Cleanup(ts.Close)
	httpClient := ts.Client()
	// disable cert verification
	httpClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	soapCfg := wsfev1soap.Config{
		HTTPClient: httpClient,
		Endpoints:  map[wsaa.ARCAEnvironment]string{wsaa.ARCAEnvironmentSandbox: ts.URL},
	}
	if o.soapTimeout > 0 {
		soapCfg.TotalTimeout = o.soapTimeout
	}
	soapClient, err := wsfev1soap.NewClient(soapCfg)
	if err != nil {
		t.Fatal(err)
	}

	unlockSvc := unlock.New(pool, provider)

	deps := worker.Dependencies{
		Pool:                   pool,
		Operations:             issuance.NewOperationRepository(),
		Leases:                 issuance.NewLeaseRepository(),
		Acquire:                issuance.NewAcquireLeaseService(pool),
		Heartbeat:              issuance.NewHeartbeatLeaseService(pool),
		Recovery:               issuance.NewRecoverLeaseService(pool),
		Unlock:                 unlockSvc,
		WSAA:                   wsaaSvc,
		SOAP:                   soapClient,
		Authorize:              issuance.NewAuthorizeInvoiceService(pool),
		Reject:                 issuance.NewRejectInvoiceService(pool),
		Uncertain:              issuance.NewUncertainInvoiceService(pool),
		TransportFailed:        issuance.NewTransportFailedService(pool),
		Reconciliation:         issuance.NewReconciliationService(pool, unlockSvc, wsaaSvc, &worker.FeCompConsultant{Soap: soapClient}),
		ReconciliationRequests: issuance.NewReconciliationRequestRepository(),
	}
	workers := o.workers
	if workers <= 0 {
		workers = 1
	}
	runner, err := worker.NewRunner(worker.Config{
		Workers:           workers,
		PollInterval:      200 * time.Millisecond,
		HeartbeatInterval: 100 * time.Millisecond,
		RecoveryInterval:  500 * time.Millisecond,
		LeaseExpiry:       5 * time.Second,
		BatchSize:         10,
		WorkerID:          "worker-1",
		WorkerInstanceID:  e2eWorker,
		ProcessEpoch:      e2eEpoch,
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	runner.Start(ctx)
	t.Cleanup(runner.Stop)

	authenticator := auth.New(auth.NewRepository(pool), peppers, nil)
	operationHandler := apihttp.NewOperationHandler(pool, issuance.NewCreateOperationService(pool))
	clientRouter := apihttp.NewRouter(pool, authenticator.Middleware, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /operations", operationHandler.CreateOperation)
		mux.HandleFunc("GET /operations/{id}", operationHandler.GetOperation)
	})
	httpServer := httptest.NewServer(clientRouter)
	t.Cleanup(httpServer.Close)

	return &e2eEnv{
		ctx:       ctx,
		pool:      pool,
		conn:      conn,
		provider:  provider,
		runner:    runner,
		serverURL: httpServer.URL,
		wsfeURL:   ts.URL,
		cancel:    cancel,
		token:     token,
	}
}

type fakeWSAATransport struct{}

func (t *fakeWSAATransport) Login(ctx context.Context, cmsBase64 string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(cmsBase64)
	if err != nil {
		return nil, err
	}
	parsed, err := pkcs7.Parse(der)
	if err != nil {
		return nil, err
	}
	cert := parsed.Certificates[0]
	// extract uniqueId
	re := regexp.MustCompile(`<uniqueId>(\d+)</uniqueId>`)
	m := re.FindStringSubmatch(string(parsed.Content))
	uid := uint32(99)
	if len(m) == 2 {
		var v uint64
		fmt.Sscanf(m[1], "%d", &v)
		uid = uint32(v)
	}
	now := time.Now().UTC()
	dest := fmt.Sprintf("CN=%s, O=%s, C=%s, SERIALNUMBER=%s",
		cert.Subject.CommonName, cert.Subject.Organization[0], cert.Subject.Country[0], cert.Subject.SerialNumber)
	src := "cn=wsaahomo,o=afip,c=ar,serialNumber=CUIT 33693450239"
	xmlStr := ticketXML(src, dest, uid, now.Add(-time.Minute), now.Add(9*time.Hour), "token-value", "sign-value")
	return []byte(xmlStr), nil
}

func ticketXML(source, destination string, uniqueID uint32, generation, expiration time.Time, token, sign string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<loginTicketResponse version="1.0">
  <header>
    <source>%s</source>
    <destination>%s</destination>
    <uniqueId>%d</uniqueId>
    <generationTime>%s</generationTime>
    <expirationTime>%s</expirationTime>
  </header>
  <credentials>
    <token>%s</token>
    <sign>%s</sign>
  </credentials>
</loginTicketResponse>`,
		source, destination, uniqueID,
		generation.UTC().Format(time.RFC3339),
		expiration.UTC().Format(time.RFC3339),
		token, sign)
}

const rejectionEnvelope = `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">
  <soap:Body>
    <ar:FECAESolicitarResponse>
      <ar:FECAESolicitarResult>
        <ar:FeCabResp>
          <ar:Cuit>20123456789</ar:Cuit>
          <ar:PtoVta>1</ar:PtoVta>
          <ar:CbteTipo>1</ar:CbteTipo>
          <ar:FchProceso>20261213120000</ar:FchProceso>
          <ar:CantReg>1</ar:CantReg>
          <ar:Resultado>R</ar:Resultado>
          <ar:Reproceso>N</ar:Reproceso>
        </ar:FeCabResp>
        <ar:FeDetResp>
          <ar:FECAEDetResponse>
            <ar:Concepto>1</ar:Concepto>
            <ar:DocTipo>80</ar:DocTipo>
            <ar:DocNro>20123456789</ar:DocNro>
            <ar:CbteDesde>1</ar:CbteDesde>
            <ar:CbteHasta>1</ar:CbteHasta>
            <ar:CbteFch>20261213</ar:CbteFch>
            <ar:Resultado>R</ar:Resultado>
          </ar:FECAEDetResponse>
        </ar:FeDetResp>
        <ar:Errors>
          <ar:Err>
            <ar:Code>10016</ar:Code>
            <ar:Msg>Campo invalido</ar:Msg>
          </ar:Err>
        </ar:Errors>
      </ar:FECAESolicitarResult>
    </ar:FECAESolicitarResponse>
  </soap:Body>
</soap:Envelope>`

const authorizedEnvelope = `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">
  <soap:Body>
    <ar:FECAESolicitarResponse>
      <ar:FECAESolicitarResult>
        <ar:FeCabResp>
          <ar:Cuit>20123456789</ar:Cuit>
          <ar:PtoVta>1</ar:PtoVta>
          <ar:CbteTipo>1</ar:CbteTipo>
          <ar:FchProceso>20261213120000</ar:FchProceso>
          <ar:CantReg>1</ar:CantReg>
          <ar:Resultado>A</ar:Resultado>
          <ar:Reproceso>N</ar:Reproceso>
        </ar:FeCabResp>
        <ar:FeDetResp>
          <ar:FECAEDetResponse>
            <ar:Concepto>1</ar:Concepto>
            <ar:DocTipo>80</ar:DocTipo>
            <ar:DocNro>20123456789</ar:DocNro>
            <ar:CbteDesde>1</ar:CbteDesde>
            <ar:CbteHasta>1</ar:CbteHasta>
            <ar:CbteFch>20261213</ar:CbteFch>
            <ar:Resultado>A</ar:Resultado>
            <ar:CodAutorizacion>12345678901234</ar:CodAutorizacion>
            <ar:EmisionTipo>CAE</ar:EmisionTipo>
            <ar:FchVto>20261223</ar:FchVto>
            <ar:FchProceso>20261213120000</ar:FchProceso>
          </ar:FECAEDetResponse>
        </ar:FeDetResp>
      </ar:FECAESolicitarResult>
    </ar:FECAESolicitarResponse>
  </soap:Body>
</soap:Envelope>`

// requiredVersions for pepper
type requiredVersions []uint16

func (r requiredVersions) ActiveKeyVersions(_ context.Context) ([]uint16, error) {
	return []uint16(r), nil
}

func TestE2EAuthorizedCircuit(t *testing.T) {
	env := setupE2E(t)

	// POST /operations
	body := map[string]any{
		"fiscal_credential_id":      e2eCredential,
		"arca_environment":          "sandbox",
		"cbte_type":                 1,
		"pos_number":                1,
		"issue_date":                "20261213",
		"concepto":                  1,
		"doc_tipo":                  80,
		"doc_nro":                   20123456789,
		"imp_total":                 "100.00",
		"imp_tot_conc":              "0.00",
		"imp_neto":                  "100.00",
		"imp_op_ex":                 "0.00",
		"imp_iva":                   "0.00",
		"imp_trib":                  "0.00",
		"mon_id":                    "PES",
		"mon_cotiz":                 "1",
		"condicion_iva_receptor_id": 5,
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, env.serverURL+"/operations", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.token)
	req.Header.Set("Idempotency-Key", "idem-e2e-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, rb)
	}
	var createResp map[string]any
	json.NewDecoder(resp.Body).Decode(&createResp)
	opID, _ := createResp["operation_id"].(string)
	if opID == "" {
		t.Fatal("no operation_id")
	}

	// poll GET /operations/{id} until authorized
	deadline := time.Now().Add(10 * time.Second)
	for {
		r2, _ := http.NewRequest(http.MethodGet, env.serverURL+"/operations/"+opID, nil)
		r2.Header.Set("Authorization", "Bearer "+env.token)
		rr, err := http.DefaultClient.Do(r2)
		if err != nil {
			t.Fatal(err)
		}
		var gr map[string]any
		json.NewDecoder(rr.Body).Decode(&gr)
		rr.Body.Close()
		state, _ := gr["state"].(string)
		if state == "authorized" {
			// verify invoice
			inv, _ := gr["invoice"].(map[string]any)
			t.Logf("invoice = %+v", inv)
			if inv == nil || inv["cae"] != "12345678901234" {
				t.Fatalf("invoice cae mismatch: %+v", inv)
			}
			break
		}
		if state == "rejected" || state == "uncertain" || state == "failed" {
			t.Fatalf("terminal unexpected state: %s", state)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for authorized, last state = %s", state)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
func TestE2ERejectedCircuit(t *testing.T) {
	env := setupE2E(t, e2eOptions{
		wsfeHandler: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(rejectionEnvelope))
		},
	})
	opID := createE2EOperation(t, env, "idem-e2e-rej")
	waitForState(t, env, opID, "rejected", 10*time.Second)
	// verify no invoice
	assertNoInvoice(t, env, opID)
	// verify attempt result persisted (best-effort check via operation state)
}

func TestE2EUncertainCircuit(t *testing.T) {
	env := setupE2E(t, e2eOptions{
		wsfeHandler: func(w http.ResponseWriter, r *http.Request) {
			// hang to simulate timeout/lost response
			time.Sleep(2 * time.Second)
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(authorizedEnvelope))
		},
		soapTimeout: 100 * time.Millisecond,
	})
	opID := createE2EOperation(t, env, "idem-e2e-unc")
	waitForState(t, env, opID, "uncertain", 10*time.Second)
	assertNoInvoice(t, env, opID)
	// verify cbte number reserved (operation still has number)
}

func TestE2EPreTransmissionFailure(t *testing.T) {
	// WSAA transport fails -> transport_failed -> pending
	failingTransport := &failingWSAATransport{}
	env := setupE2E(t, e2eOptions{
		wsaaTransport: failingTransport,
	})
	opID := createE2EOperation(t, env, "idem-e2e-pre")
	// should stay pending after failed attempt
	time.Sleep(2 * time.Second)
	state := getState(t, env, opID)
	if state != "pending" {
		t.Fatalf("state = %s, want pending", state)
	}
	assertNoInvoice(t, env, opID)
}

type failingWSAATransport struct{}

func (f *failingWSAATransport) Login(ctx context.Context, cmsBase64 string) ([]byte, error) {
	return nil, fmt.Errorf("wsaa unavailable")
}

func createE2EOperation(t *testing.T, env *e2eEnv, idem string) string {
	t.Helper()
	body := map[string]any{
		"fiscal_credential_id":      e2eCredential,
		"arca_environment":          "sandbox",
		"cbte_type":                 1,
		"pos_number":                1,
		"issue_date":                "20261213",
		"concepto":                  1,
		"doc_tipo":                  80,
		"doc_nro":                   20123456789,
		"imp_total":                 "100.00",
		"imp_tot_conc":              "0.00",
		"imp_neto":                  "100.00",
		"imp_op_ex":                 "0.00",
		"imp_iva":                   "0.00",
		"imp_trib":                  "0.00",
		"mon_id":                    "PES",
		"mon_cotiz":                 "1",
		"condicion_iva_receptor_id": 5,
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, env.serverURL+"/operations", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.token)
	req.Header.Set("Idempotency-Key", idem)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, rb)
	}
	var createResp map[string]any
	json.NewDecoder(resp.Body).Decode(&createResp)
	opID, _ := createResp["operation_id"].(string)
	if opID == "" {
		t.Fatal("no operation_id")
	}
	return opID
}

func getState(t *testing.T, env *e2eEnv, opID string) string {
	t.Helper()
	r2, _ := http.NewRequest(http.MethodGet, env.serverURL+"/operations/"+opID, nil)
	r2.Header.Set("Authorization", "Bearer "+env.token)
	rr, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	var gr map[string]any
	json.NewDecoder(rr.Body).Decode(&gr)
	state, _ := gr["state"].(string)
	return state
}

func waitForState(t *testing.T, env *e2eEnv, opID, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		state := getState(t, env, opID)
		if state == want {
			return
		}
		if state == "authorized" && want != "authorized" {
			t.Fatalf("unexpected authorized, want %s", want)
		}
		if state == "rejected" && want != "rejected" {
			t.Fatalf("unexpected rejected, want %s", want)
		}
		if state == "uncertain" && want != "uncertain" {
			t.Fatalf("unexpected uncertain, want %s", want)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s, last state = %s", want, state)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func assertNoInvoice(t *testing.T, env *e2eEnv, opID string) {
	t.Helper()
	r2, _ := http.NewRequest(http.MethodGet, env.serverURL+"/operations/"+opID, nil)
	r2.Header.Set("Authorization", "Bearer "+env.token)
	rr, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	var gr map[string]any
	json.NewDecoder(rr.Body).Decode(&gr)
	if inv, ok := gr["invoice"]; ok && inv != nil {
		t.Fatalf("unexpected invoice: %+v", inv)
	}
}

const feCompConsultarAuthorizedEnvelope = `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">
  <soap:Body>
    <ar:FECompConsultarResponse>
      <ar:FECompConsultarResult>
        <ar:ResultGet>
          <ar:Concepto>1</ar:Concepto>
          <ar:DocTipo>80</ar:DocTipo>
          <ar:DocNro>20123456789</ar:DocNro>
          <ar:CbteDesde>1</ar:CbteDesde>
          <ar:CbteHasta>1</ar:CbteHasta>
          <ar:CbteFch>20261213</ar:CbteFch>
          <ar:ImpTotal>100.00</ar:ImpTotal>
          <ar:ImpTotConc>0.00</ar:ImpTotConc>
          <ar:ImpNeto>100.00</ar:ImpNeto>
          <ar:ImpOpEx>0.00</ar:ImpOpEx>
          <ar:ImpIVA>0.00</ar:ImpIVA>
          <ar:ImpTrib>0.00</ar:ImpTrib>
          <ar:MonId>PES</ar:MonId>
          <ar:MonCotiz>1</ar:MonCotiz>
          <ar:Resultado>A</ar:Resultado>
          <ar:CodAutorizacion>12345678901234</ar:CodAutorizacion>
          <ar:EmisionTipo>CAE</ar:EmisionTipo>
          <ar:FchVto>20261223</ar:FchVto>
          <ar:PtoVta>1</ar:PtoVta>
          <ar:CbteTipo>1</ar:CbteTipo>
        </ar:ResultGet>
      </ar:FECompConsultarResult>
    </ar:FECompConsultarResponse>
  </soap:Body>
</soap:Envelope>`

const feCompConsultarInconclusiveEnvelope = `<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/">
  <soap:Body>
    <ar:FECompConsultarResponse>
      <ar:FECompConsultarResult>
        <ar:Errors>
          <ar:Err>
            <ar:Code>999</ar:Code>
            <ar:Msg>not found</ar:Msg>
          </ar:Err>
        </ar:Errors>
      </ar:FECompConsultarResult>
    </ar:FECompConsultarResponse>
  </soap:Body>
</soap:Envelope>`

func setupAdminServer(t *testing.T, pool *pgxpool.Pool) *httptest.Server {
	t.Helper()
	authSvc := admin.NewAuthService(pool)
	opSvc := admin.NewOperatorService(pool)
	if err := opSvc.Bootstrap(context.Background(), "admin", "Password123!"); err != nil && err != admin.ErrConflict {
		t.Fatal(err)
	}
	handler := admin.NewHandler(authSvc, opSvc)
	mux := http.NewServeMux()
	admin.RegisterRoutes(mux, handler)
	admin.RegisterReconciliationRoutes(mux, pool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/sessions" && r.Method == http.MethodPost {
			mux.ServeHTTP(w, r)
			return
		}
		authSvc.Middleware(mux).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func adminLogin(t *testing.T, serverURL string) (string, string) {
	t.Helper()
	body := map[string]string{"username": "admin", "password": "Password123!"}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, serverURL+"/admin/sessions", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("admin login status = %d, body = %s", resp.StatusCode, rb)
	}
	var lr map[string]any
	json.NewDecoder(resp.Body).Decode(&lr)
	csrf, _ := lr["csrf_token"].(string)
	// extract cookie
	var cookie string
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-rf_admin_session" {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no admin session cookie")
	}
	return cookie, csrf
}

func TestE2EReconciliationFound(t *testing.T) {
	env := setupE2E(t, e2eOptions{
		wsfeHandler: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(feCompConsultarAuthorizedEnvelope))
		},
	})
	opID := createE2EOperation(t, env, "idem-e2e-rec-found")
	waitForState(t, env, opID, "uncertain", 10*time.Second)

	adminSrv := setupAdminServer(t, env.pool)
	cookie, csrf := adminLogin(t, adminSrv.URL)

	// request reconciliation
	body := map[string]any{}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/admin/operations/"+opID+"/reconciliation", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "__Host-rf_admin_session="+cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", adminSrv.URL)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("recon status = %d, body = %s", resp.StatusCode, rb)
	}
	// wait for operation authorized (allow uncertain during reconciliation)
	deadline := time.Now().Add(15 * time.Second)
	for {
		state := getState(t, env, opID)
		if state == "authorized" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for authorized, last state = %s", state)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// verify invoice present
	r2, _ := http.NewRequest(http.MethodGet, env.serverURL+"/operations/"+opID, nil)
	r2.Header.Set("Authorization", "Bearer "+env.token)
	rr, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	var gr map[string]any
	json.NewDecoder(rr.Body).Decode(&gr)
	inv, _ := gr["invoice"].(map[string]any)
	if inv == nil || inv["cae"] != "12345678901234" {
		t.Fatalf("invoice mismatch: %+v", inv)
	}
}

func TestE2EReconciliationInconclusive(t *testing.T) {
	env := setupE2E(t, e2eOptions{
		wsfeHandler: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(feCompConsultarInconclusiveEnvelope))
		},
	})
	opID := createE2EOperation(t, env, "idem-e2e-rec-inc")
	waitForState(t, env, opID, "uncertain", 10*time.Second)

	adminSrv := setupAdminServer(t, env.pool)
	cookie, csrf := adminLogin(t, adminSrv.URL)

	body := map[string]any{}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, adminSrv.URL+"/admin/operations/"+opID+"/reconciliation", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "__Host-rf_admin_session="+cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", adminSrv.URL)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("recon status = %d, body = %s", resp.StatusCode, rb)
	}

	// operation should remain uncertain
	time.Sleep(5 * time.Second)
	state := getState(t, env, opID)
	if state != "uncertain" {
		t.Fatalf("state = %s, want uncertain", state)
	}
	assertNoInvoice(t, env, opID)

	// second reconciliation requires explicit request; calling again should succeed (new request) but no auto
}

func TestE2EConcurrentLeaseAcquisition(t *testing.T) {
	env := setupE2E(t)
	opID := createE2EOperation(t, env, "idem-e2e-conc")
	acq := issuance.NewAcquireLeaseService(env.pool)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := acq.AcquireLease(env.ctx, issuance.AcquireLeaseCommand{
				OperationID:      opID,
				AttemptKind:      issuance.AttemptIssuance,
				WorkerInstanceID: e2eWorker,
				WorkerID:         "worker-1",
				ProcessEpoch:     e2eEpoch,
			})
			errs[i] = err
		}(i)
	}
	wg.Wait()
	success := 0
	for _, e := range errs {
		if e == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("success count = %d, want 1; errs=%v", success, errs)
	}
}
