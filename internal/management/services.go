package management

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/pepper"
)

type TenantService struct {
	db      Transactor
	tenants *TenantRepository
	keys    *APIKeyRepository
	audit   *AuditRepository
	now     func() time.Time
}

func NewTenantService(db Transactor) *TenantService {
	return &TenantService{
		db:      db,
		tenants: NewTenantRepository(),
		keys:    NewAPIKeyRepository(),
		audit:   NewAuditRepository(),
	}
}

func (s *TenantService) DisableTenant(ctx context.Context, actor Actor, tenantID string) error {
	if err := actor.validate(); err != nil {
		return err
	}
	if !validUUID(tenantID) {
		return ErrValidation
	}
	return s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		tenant, err := s.tenants.Lock(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if tenant.State == "disabled" {
			return nil
		}
		now := nowUTC(s.now)
		if _, err := s.tenants.LockActiveKeys(ctx, tx, tenantID); err != nil {
			return err
		}
		if err := s.tenants.SetState(ctx, tx, tenantID, "disabled", &now); err != nil {
			return err
		}
		keyIDs, err := s.tenants.RevokeActiveKeys(ctx, tx, tenantID, "tenant_disabled", now)
		if err != nil {
			return err
		}
		tenantIDPtr := tenantID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "tenant_disabled", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		for _, keyID := range keyIDs {
			id := keyID
			key, err := s.keys.Get(ctx, tx, id)
			if err != nil {
				return err
			}
			appID := key.ApplicationID
			if err := s.audit.Insert(ctx, tx, AuditEvent{
				EventType: "api_key_revoked", OccurredAt: now, ActorType: "operator",
				ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appID, APIKeyID: &id, Result: "success",
			}); err != nil {
				return errors.Join(ErrAudit, err)
			}
		}
		return nil
	})
}

func (s *TenantService) EnableTenant(ctx context.Context, actor Actor, tenantID string) error {
	if err := actor.validate(); err != nil {
		return err
	}
	if !validUUID(tenantID) {
		return ErrValidation
	}
	return s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		tenant, err := s.tenants.Lock(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if tenant.State == "active" {
			return nil
		}
		now := nowUTC(s.now)
		if err := s.tenants.SetState(ctx, tx, tenantID, "active", nil); err != nil {
			return err
		}
		tenantIDPtr := tenantID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "tenant_enabled", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		return nil
	})
}

type ApplicationService struct {
	db      Transactor
	tenants *TenantRepository
	apps    *ApplicationRepository
	keys    *APIKeyRepository
	audit   *AuditRepository
	now     func() time.Time
}

func NewApplicationService(db Transactor) *ApplicationService {
	return &ApplicationService{
		db:      db,
		tenants: NewTenantRepository(),
		apps:    NewApplicationRepository(),
		keys:    NewAPIKeyRepository(),
		audit:   NewAuditRepository(),
	}
}

func (s *ApplicationService) CreateApplication(ctx context.Context, actor Actor, tenantID string, req CreateApplicationRequest) (ApplicationResponse, error) {
	if err := actor.validate(); err != nil {
		return ApplicationResponse{}, err
	}
	if !validUUID(tenantID) {
		return ApplicationResponse{}, ErrValidation
	}
	if err := validateApplicationName(req.Name); err != nil {
		return ApplicationResponse{}, err
	}
	var response ApplicationResponse
	err := s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		tenant, err := s.tenants.Lock(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if tenant.State != "active" {
			return ErrInvalidState
		}
		appID, err := newUUID()
		if err != nil {
			return err
		}
		if err := s.apps.Create(ctx, tx, Application{ID: appID, TenantID: tenantID, Name: req.Name}); err != nil {
			return err
		}
		app, err := s.apps.Get(ctx, tx, appID)
		if err != nil {
			return err
		}
		now := nowUTC(s.now)
		tenantIDPtr := tenantID
		appIDPtr := appID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "application_created", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		response = s.apps.ToResponse(app)
		return nil
	})
	if err != nil {
		return ApplicationResponse{}, err
	}
	return response, nil
}

func (s *ApplicationService) DisableApplication(ctx context.Context, actor Actor, applicationID string) error {
	if err := actor.validate(); err != nil {
		return err
	}
	if !validUUID(applicationID) {
		return ErrValidation
	}
	return s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		app, err := s.apps.Get(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		tenant, err := s.tenants.Lock(ctx, tx, app.TenantID)
		if err != nil {
			return err
		}
		lockedApp, err := s.apps.Lock(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		if lockedApp.State == "disabled" {
			return nil
		}
		if _, err := s.keys.LockActiveByApplication(ctx, tx, applicationID); err != nil {
			return err
		}
		now := nowUTC(s.now)
		if err := s.apps.SetState(ctx, tx, applicationID, "disabled", &now); err != nil {
			return err
		}
		keyIDs, err := s.apps.RevokeActiveKeys(ctx, tx, applicationID, "application_disabled", now)
		if err != nil {
			return err
		}
		tenantIDPtr := lockedApp.TenantID
		appIDPtr := applicationID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "application_disabled", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		for _, keyID := range keyIDs {
			id := keyID
			if err := s.audit.Insert(ctx, tx, AuditEvent{
				EventType: "api_key_revoked", OccurredAt: now, ActorType: "operator",
				ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, APIKeyID: &id, Result: "success",
			}); err != nil {
				return errors.Join(ErrAudit, err)
			}
		}
		_ = tenant
		return nil
	})
}

func (s *ApplicationService) EnableApplication(ctx context.Context, actor Actor, applicationID string) error {
	if err := actor.validate(); err != nil {
		return err
	}
	if !validUUID(applicationID) {
		return ErrValidation
	}
	return s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		app, err := s.apps.Get(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		tenant, err := s.tenants.Lock(ctx, tx, app.TenantID)
		if err != nil {
			return err
		}
		lockedApp, err := s.apps.Lock(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		if lockedApp.State == "active" {
			return nil
		}
		if tenant.State != "active" {
			return ErrInvalidState
		}
		now := nowUTC(s.now)
		if err := s.apps.SetState(ctx, tx, applicationID, "active", nil); err != nil {
			return err
		}
		tenantIDPtr := lockedApp.TenantID
		appIDPtr := applicationID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "application_enabled", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		return nil
	})
}

type APIKeyService struct {
	db      Transactor
	tenants *TenantRepository
	apps    *ApplicationRepository
	keys    *APIKeyRepository
	audit   *AuditRepository
	peppers *pepper.Set
	now     func() time.Time
}

func NewAPIKeyService(db Transactor, peppers *pepper.Set) *APIKeyService {
	return &APIKeyService{
		db:      db,
		tenants: NewTenantRepository(),
		apps:    NewApplicationRepository(),
		keys:    NewAPIKeyRepository(),
		audit:   NewAuditRepository(),
		peppers: peppers,
	}
}

func (s *APIKeyService) IssueKey(ctx context.Context, actor Actor, applicationID string, req IssueAPIKeyRequest) (IssuedAPIKey, error) {
	if err := actor.validate(); err != nil {
		return IssuedAPIKey{}, err
	}
	if !validUUID(applicationID) {
		return IssuedAPIKey{}, ErrValidation
	}
	now := nowUTC(s.now)
	if err := validateExpiresAt(req.ExpiresAt, now); err != nil {
		return IssuedAPIKey{}, err
	}
	if s.peppers == nil {
		return IssuedAPIKey{}, ErrPersistence
	}
	var result IssuedAPIKey
	err := s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		app, err := s.apps.Get(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		tenant, err := s.tenants.Lock(ctx, tx, app.TenantID)
		if err != nil {
			return err
		}
		lockedApp, err := s.apps.Lock(ctx, tx, applicationID)
		if err != nil {
			return err
		}
		if tenant.State != "active" || lockedApp.State != "active" {
			return ErrInvalidState
		}
		keyID, _, secret, token, err := newAPIKeyToken()
		if err != nil {
			return err
		}
		defer clearBytes(secret[:])
		activeVersion := s.peppers.ActiveVersion()
		pepperKey, ok := s.peppers.Key(activeVersion)
		if !ok {
			return ErrPersistence
		}
		mac := hmac.New(sha256.New, pepperKey[:])
		_, _ = mac.Write([]byte(token))
		hash := mac.Sum(nil)
		clearBytes(pepperKey[:])
		key := APIKey{
			ID:             keyID,
			ApplicationID:  lockedApp.ID,
			TenantID:       lockedApp.TenantID,
			KeyHash:        hash,
			HashKeyVersion: int16(activeVersion),
			KeyPrefix:      token[:8],
			ExpiresAt:      req.ExpiresAt,
		}
		if err := s.keys.Insert(ctx, tx, key); err != nil {
			clearBytes(hash)
			return err
		}
		clearBytes(hash)
		issuedKey, err := s.keys.Get(ctx, tx, keyID)
		if err != nil {
			return err
		}
		now := nowUTC(s.now)
		tenantIDPtr := lockedApp.TenantID
		appIDPtr := lockedApp.ID
		keyIDPtr := keyID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "api_key_issued", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, APIKeyID: &keyIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		result = IssuedAPIKey{Key: s.keys.ToResponse(issuedKey), Token: token}
		return nil
	})
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return result, nil
}

func (s *APIKeyService) RotateKey(ctx context.Context, actor Actor, keyID string, req RotateAPIKeyRequest) (IssuedAPIKey, error) {
	if err := actor.validate(); err != nil {
		return IssuedAPIKey{}, err
	}
	if !validUUID(keyID) {
		return IssuedAPIKey{}, ErrValidation
	}
	now := nowUTC(s.now)
	if err := validateExpiresAt(req.ExpiresAt, now); err != nil {
		return IssuedAPIKey{}, err
	}
	if s.peppers == nil {
		return IssuedAPIKey{}, ErrPersistence
	}
	var result IssuedAPIKey
	err := s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		oldKey, err := s.keys.Get(ctx, tx, keyID)
		if err != nil {
			return err
		}
		tenant, err := s.tenants.Lock(ctx, tx, oldKey.TenantID)
		if err != nil {
			return err
		}
		lockedApp, err := s.apps.Lock(ctx, tx, oldKey.ApplicationID)
		if err != nil {
			return err
		}
		lockedKey, err := s.keys.Lock(ctx, tx, keyID)
		if err != nil {
			return err
		}
		if lockedKey.State != "active" {
			return ErrInvalidState
		}
		if tenant.State != "active" || lockedApp.State != "active" {
			return ErrInvalidState
		}
		newKeyID, _, secret, token, err := newAPIKeyToken()
		if err != nil {
			return err
		}
		defer clearBytes(secret[:])
		activeVersion := s.peppers.ActiveVersion()
		pepperKey, ok := s.peppers.Key(activeVersion)
		if !ok {
			return ErrPersistence
		}
		mac := hmac.New(sha256.New, pepperKey[:])
		_, _ = mac.Write([]byte(token))
		hash := mac.Sum(nil)
		clearBytes(pepperKey[:])
		newKey := APIKey{
			ID:             newKeyID,
			ApplicationID:  lockedKey.ApplicationID,
			TenantID:       lockedKey.TenantID,
			KeyHash:        hash,
			HashKeyVersion: int16(activeVersion),
			KeyPrefix:      token[:8],
			ExpiresAt:      req.ExpiresAt,
		}
		if err := s.keys.Insert(ctx, tx, newKey); err != nil {
			clearBytes(hash)
			return err
		}
		clearBytes(hash)
		revoked, err := s.keys.Revoke(ctx, tx, keyID, "rotated", &newKeyID, now)
		if err != nil {
			return err
		}
		if !revoked {
			return ErrConflict
		}
		issuedKey, err := s.keys.Get(ctx, tx, newKeyID)
		if err != nil {
			return err
		}
		tenantIDPtr := lockedKey.TenantID
		appIDPtr := lockedKey.ApplicationID
		newKeyIDPtr := newKeyID
		oldKeyIDPtr := keyID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "api_key_issued", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, APIKeyID: &newKeyIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "api_key_rotated", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, APIKeyID: &oldKeyIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		result = IssuedAPIKey{Key: s.keys.ToResponse(issuedKey), Token: token}
		return nil
	})
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return result, nil
}

func (s *APIKeyService) RevokeKey(ctx context.Context, actor Actor, keyID string) error {
	if err := actor.validate(); err != nil {
		return err
	}
	if !validUUID(keyID) {
		return ErrValidation
	}
	return s.db.WithinTx(ctx, func(tx pgx.Tx) error {
		oldKey, err := s.keys.Get(ctx, tx, keyID)
		if err != nil {
			return err
		}
		tenant, err := s.tenants.Lock(ctx, tx, oldKey.TenantID)
		if err != nil {
			return err
		}
		lockedApp, err := s.apps.Lock(ctx, tx, oldKey.ApplicationID)
		if err != nil {
			return err
		}
		lockedKey, err := s.keys.Lock(ctx, tx, keyID)
		if err != nil {
			return err
		}
		_ = tenant
		_ = lockedApp
		if lockedKey.State == "revoked" {
			return nil
		}
		if lockedKey.State != "active" {
			return ErrInvalidState
		}
		now := nowUTC(s.now)
		revoked, err := s.keys.Revoke(ctx, tx, keyID, "manual", nil, now)
		if err != nil {
			return err
		}
		if !revoked {
			return ErrConflict
		}
		tenantIDPtr := lockedKey.TenantID
		appIDPtr := lockedKey.ApplicationID
		keyIDPtr := keyID
		if err := s.audit.Insert(ctx, tx, AuditEvent{
			EventType: "api_key_revoked", OccurredAt: now, ActorType: "operator",
			ActorID: actor.ID, TenantID: &tenantIDPtr, ApplicationID: &appIDPtr, APIKeyID: &keyIDPtr, Result: "success",
		}); err != nil {
			return errors.Join(ErrAudit, err)
		}
		return nil
	})
}

func newAPIKeyToken() (string, string, [32]byte, string, error) {
	id, err := newUUID()
	if err != nil {
		return "", "", [32]byte{}, "", err
	}
	compact := strings.ReplaceAll(id, "-", "")
	var secret [32]byte
	if _, err := cryptoRandRead(secret[:]); err != nil {
		return "", "", [32]byte{}, "", err
	}
	secretText := base64.RawURLEncoding.EncodeToString(secret[:])
	token := "rfk_" + compact + "_" + secretText
	return id, compact, secret, token, nil
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
