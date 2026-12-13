package credential

// Kind classifies a credential error without exposing certificate or key data.
type Kind string

const (
	KindInvalidFormat            Kind = "invalid_format"
	KindUnsupportedVersion       Kind = "unsupported_version"
	KindMalformedJSON            Kind = "malformed_json"
	KindMissingField             Kind = "missing_field"
	KindUnknownField             Kind = "unknown_field"
	KindDuplicateField           Kind = "duplicate_field"
	KindOversized                Kind = "oversized"
	KindMalformedBase64          Kind = "malformed_base64"
	KindMalformedPEM             Kind = "malformed_pem"
	KindMultipleCertificates     Kind = "multiple_certificates"
	KindMalformedCertificate     Kind = "malformed_certificate"
	KindMalformedPrivateKey      Kind = "malformed_private_key"
	KindUnsupportedKeyType       Kind = "unsupported_key_type"
	KindWeakKey                  Kind = "weak_key"
	KindKeyTooLarge              Kind = "key_too_large"
	KindKeyMismatch              Kind = "key_mismatch"
	KindCertificateExpired       Kind = "certificate_expired"
	KindCertificateNotYetValid   Kind = "certificate_not_yet_valid"
	KindCertificateNotForSigning Kind = "certificate_not_for_signing"
	KindCertificateIsCA          Kind = "certificate_is_ca"
	KindIssuerMismatch           Kind = "issuer_mismatch"
	KindIssuerUnverifiable       Kind = "issuer_unverifiable"
	KindInvalidIdentity          Kind = "invalid_identity"
	KindEncryptedPrivateKey      Kind = "encrypted_private_key"
	KindClosed                   Kind = "material_closed"
)

func (k Kind) String() string { return string(k) }

// Error carries a category and the field that failed. Field only holds names
// defined by this package; it never holds input values.
type Error struct {
	Kind  Kind
	Field string
}

func (e *Error) Error() string {
	if e == nil {
		return "fiscal credential error"
	}
	if e.Field == "" {
		return "fiscal credential: " + string(e.Kind)
	}
	return "fiscal credential: " + string(e.Kind) + " in " + e.Field
}

// Is lets callers match a category with errors.Is against the sentinel errors.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t != nil && e != nil && t.Kind == e.Kind
}

func newError(kind Kind, field string) error {
	return &Error{Kind: kind, Field: field}
}

// Sentinel errors for errors.Is. They carry no input data.
var (
	ErrInvalidFormat            = &Error{Kind: KindInvalidFormat}
	ErrUnsupportedVersion       = &Error{Kind: KindUnsupportedVersion}
	ErrMalformedJSON            = &Error{Kind: KindMalformedJSON}
	ErrMissingField             = &Error{Kind: KindMissingField}
	ErrUnknownField             = &Error{Kind: KindUnknownField}
	ErrDuplicateField           = &Error{Kind: KindDuplicateField}
	ErrOversized                = &Error{Kind: KindOversized}
	ErrMalformedBase64          = &Error{Kind: KindMalformedBase64}
	ErrMalformedPEM             = &Error{Kind: KindMalformedPEM}
	ErrMultipleCertificates     = &Error{Kind: KindMultipleCertificates}
	ErrMalformedCertificate     = &Error{Kind: KindMalformedCertificate}
	ErrMalformedPrivateKey      = &Error{Kind: KindMalformedPrivateKey}
	ErrUnsupportedKeyType       = &Error{Kind: KindUnsupportedKeyType}
	ErrWeakKey                  = &Error{Kind: KindWeakKey}
	ErrKeyTooLarge              = &Error{Kind: KindKeyTooLarge}
	ErrKeyMismatch              = &Error{Kind: KindKeyMismatch}
	ErrCertificateExpired       = &Error{Kind: KindCertificateExpired}
	ErrCertificateNotYetValid   = &Error{Kind: KindCertificateNotYetValid}
	ErrCertificateNotForSigning = &Error{Kind: KindCertificateNotForSigning}
	ErrCertificateIsCA          = &Error{Kind: KindCertificateIsCA}
	ErrIssuerMismatch           = &Error{Kind: KindIssuerMismatch}
	ErrIssuerUnverifiable       = &Error{Kind: KindIssuerUnverifiable}
	ErrInvalidIdentity          = &Error{Kind: KindInvalidIdentity}
	ErrEncryptedPrivateKey      = &Error{Kind: KindEncryptedPrivateKey}
	ErrClosed                   = &Error{Kind: KindClosed}
)
