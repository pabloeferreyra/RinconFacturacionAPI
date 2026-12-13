package credentialstore

import "errors"

var (
	ErrCredentialUnavailable = errors.New("credential version is unavailable")
	ErrWrapperUnavailable    = errors.New("exact DEK wrapper is unavailable")
	ErrWrapperSaltMissing    = errors.New("DEK wrapper has no salt")
	ErrWrapperSaltInvalid    = errors.New("DEK wrapper salt is invalid")
	ErrMaterialMismatch      = errors.New("credential material does not match the admitted lease")
	ErrQuarantineFailed      = errors.New("could not quarantine material")
)
