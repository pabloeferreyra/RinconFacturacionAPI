package unlock

import "errors"

var (
	ErrInvalidAdmitted                   = errors.New("invalid admitted credential")
	ErrInvalidAdministrativeRequest      = errors.New("invalid administrative credential request")
	ErrAdministrativeAuthorizationClosed = errors.New("administrative authorization is closed")
	ErrAdministrativeIdentityMismatch    = errors.New("administrative credential identity does not match")
	ErrAdministrativeVersionMismatch     = errors.New("administrative credential version does not match")
	ErrOperatorUnavailable               = errors.New("administrative operator is unavailable")
	ErrOperatorDisabled                  = errors.New("administrative operator is disabled")
	ErrTenantUnavailable                 = errors.New("administrative tenant is unavailable")
	ErrTenantDisabled                    = errors.New("administrative tenant is disabled")
	ErrCredentialInactive                = errors.New("administrative credential is inactive")
	ErrCredentialUnavailable             = errors.New("administrative credential is unavailable")
	ErrARCAEnvironmentMismatch           = errors.New("administrative ARCA environment does not match")
	ErrMKUnavailable                     = errors.New("administrative master key is unavailable")
	ErrEnvironmentMismatch               = errors.New("lease crypto environment does not match the keyring")
	ErrTenantMismatch                    = errors.New("credential tenant does not match the admitted tenant")
	ErrCredentialQuarantined             = errors.New("credential version is quarantined")
	ErrWrapperUnavailable                = errors.New("admitted DEK wrapper is unavailable")
	ErrContextMismatch                   = errors.New("persisted context does not match the canonical context")
	ErrAuthentication                    = errors.New("credential material authentication failed")
	ErrInvalidMaterial                   = errors.New("decrypted credential material is invalid")
	ErrQuarantineFailed                  = errors.New("could not quarantine failed material")
)
