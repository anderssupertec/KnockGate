package pki

import (
	"crypto/ecdsa"
	"crypto/x509"
	"time"
)

const (
	KeyAlgorithmECDSAP256 = "ECDSA-P256"

	DefaultRootValidity         = 10 * 365 * 24 * time.Hour
	DefaultIntermediateValidity = 5 * 365 * 24 * time.Hour
	DefaultDeviceValidity       = 90 * 24 * time.Hour

	MinDeviceValidity = 24 * time.Hour
	MaxDeviceValidity = 90 * 24 * time.Hour
)

type CA struct {
	Certificate *x509.Certificate
	PrivateKey  *ecdsa.PrivateKey
}

type IntermediateCARequest struct {
	CSRDER     []byte
	PrivateKey *ecdsa.PrivateKey
}

type DeviceCertificate struct {
	ClientID    uint32
	Certificate *x509.Certificate
	IssuedAt    time.Time
	ExpiresAt   time.Time
}

type CAConfig struct {
	CommonName string
	Validity   time.Duration
}

type DeviceCertificateConfig struct {
	ClientID uint32
	Validity time.Duration
}
