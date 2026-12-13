package keyring

import "errors"

var (
	ErrInvalidConfig      = errors.New("invalid keyring configuration")
	ErrInvalidEnvironment = errors.New("invalid crypto environment")
	ErrInvalidVersion     = errors.New("invalid key version")
	ErrInvalidUUID        = errors.New("invalid UUID")
	ErrSecretMissing      = errors.New("MK secret is missing")
	ErrSecretDuplicate    = errors.New("duplicate MK secret")
	ErrSecretInvalid      = errors.New("invalid MK secret")
	ErrSecretLength       = errors.New("invalid MK secret length")
	ErrMKNotFound         = errors.New("MK version is not loaded")
	ErrClosed             = errors.New("keyring is closed")
	ErrInvalidKey         = errors.New("invalid key")
	ErrInvalidSalt        = errors.New("invalid salt")
	ErrInvalidNonce       = errors.New("invalid nonce")
	ErrInvalidCiphertext  = errors.New("invalid ciphertext")
	ErrInvalidContext     = errors.New("invalid canonical context")
	ErrAuthentication     = errors.New("authenticated encryption failed")
)
