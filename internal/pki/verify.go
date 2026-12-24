package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

const maxDeviceSerialBits = 159

type VerifyConfig struct {
	RootCA         *x509.Certificate
	IntermediateCA *x509.Certificate
	ClientID       uint32
	CurrentTime    time.Time
}

func VerifyDeviceCertificate(
	certificate *x509.Certificate,
	config VerifyConfig,
) error {
	if certificate == nil {
		return ErrInvalidCertificate
	}

	if config.RootCA == nil || config.IntermediateCA == nil {
		return ErrInvalidCA
	}

	if config.ClientID == 0 {
		return ErrInvalidClientID
	}

	if certificate.SerialNumber == nil ||
		certificate.SerialNumber.Sign() <= 0 ||
		certificate.SerialNumber.BitLen() > maxDeviceSerialBits {
		return ErrInvalidCertificate
	}

	now := config.CurrentTime
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if now.Before(certificate.NotBefore) {
		return ErrCertificateNotYetValid
	}
	if !now.Before(certificate.NotAfter) {
		return ErrCertificateExpired
	}

	if certificate.IsCA ||
		!certificate.BasicConstraintsValid ||
		certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return ErrInvalidCertificate
	}

	if len(certificate.ExtKeyUsage) != 1 ||
		certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return ErrInvalidCertificate
	}

	publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return ErrUnsupportedKeyType
	}

	if len(certificate.URIs) != 1 {
		return ErrCertificateMismatch
	}

	expectedURI := fmt.Sprintf("urn:knockgate:device:%d", config.ClientID)
	if certificate.URIs[0].String() != expectedURI {
		return ErrCertificateMismatch
	}

	if len(certificate.DNSNames) != 0 ||
		len(certificate.IPAddresses) != 0 ||
		len(certificate.EmailAddresses) != 0 {
		return ErrInvalidCertificate
	}

	roots := x509.NewCertPool()
	roots.AddCert(config.RootCA)

	intermediates := x509.NewCertPool()
	intermediates.AddCert(config.IntermediateCA)

	_, err := certificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUntrustedCertificate, err)
	}

	if err := verifyDeviceURI(certificate.URIs[0], config.ClientID); err != nil {
		return err
	}

	return nil
}

func verifyDeviceURI(deviceURI *url.URL, clientID uint32) error {
	if deviceURI == nil {
		return ErrCertificateMismatch
	}

	expected := "urn:knockgate:device:" + strconv.FormatUint(
		uint64(clientID),
		10,
	)

	if deviceURI.String() != expected {
		return ErrCertificateMismatch
	}

	return nil
}
