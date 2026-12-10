package admin

import "errors"

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrSessionInvalid     = errors.New("invalid session")
	ErrForbidden          = errors.New("forbidden")
	ErrNotFound           = errors.New("not found")
	ErrConflict           = errors.New("conflict")
	ErrValidation         = errors.New("validation error")
	ErrLastAdmin          = errors.New("last admin")
	ErrThrottled          = errors.New("throttled")
	ErrPersistence        = errors.New("persistence error")
	ErrAudit              = errors.New("audit error")
)
