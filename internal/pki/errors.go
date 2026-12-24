package pki

import "errors"

var (
	ErrInvalidCA              = errors.New("invalid certificate authority")
	ErrInvalidCSR             = errors.New("invalid certificate signing request")
	ErrInvalidCertificate     = errors.New("invalid certificate")
	ErrInvalidClientID        = errors.New("invalid client ID")
	ErrCertificateExpired     = errors.New("certificate has expired")
	ErrCertificateNotYetValid = errors.New("certificate is not yet valid")
	ErrCertificateRevoked     = errors.New("certificate has been revoked")
	ErrCertificateMismatch    = errors.New("certificate identity mismatch")
	ErrUntrustedCertificate   = errors.New("untrusted certificate")
	ErrUnsupportedKeyType     = errors.New("unsupported private key type")
	ErrInvalidValidityPeriod  = errors.New("invalid certificate validity period")
	ErrInvalidCRL             = errors.New("invalid certificate revocation list")
	ErrCRLExpired             = errors.New("certificate revocation list has expired")
)
