package unlock

import "errors"

var (
	ErrInvalidAdmitted       = errors.New("invalid admitted credential")
	ErrEnvironmentMismatch   = errors.New("lease crypto environment does not match the keyring")
	ErrTenantMismatch        = errors.New("credential tenant does not match the admitted tenant")
	ErrCredentialQuarantined = errors.New("credential version is quarantined")
	ErrWrapperUnavailable    = errors.New("admitted DEK wrapper is unavailable")
	ErrContextMismatch       = errors.New("persisted context does not match the canonical context")
	ErrAuthentication        = errors.New("credential material authentication failed")
	ErrInvalidMaterial       = errors.New("decrypted credential material is invalid")
	ErrQuarantineFailed      = errors.New("could not quarantine failed material")
)
