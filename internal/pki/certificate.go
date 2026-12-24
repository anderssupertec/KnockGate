package pki

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

const deviceCertificateMaxSerialBits = 159

func IssueDeviceCertificate(
	intermediate *CA,
	csrDER []byte,
	config DeviceCertificateConfig,
) (*DeviceCertificate, error) {
	if !isValidCA(intermediate) {
		return nil, ErrInvalidCA
	}

	if config.ClientID == 0 {
		return nil, ErrInvalidClientID
	}

	validity := config.Validity
	if validity == 0 {
		validity = DefaultDeviceValidity
	}
	if validity < MinDeviceValidity || validity > MaxDeviceValidity {
		return nil, ErrInvalidValidityPeriod
	}

	now := time.Now().UTC()
	if now.Before(intermediate.Certificate.NotBefore) ||
		!now.Before(intermediate.Certificate.NotAfter) {
		return nil, ErrInvalidCA
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}

	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: invalid signature", ErrInvalidCSR)
	}

	publicKey, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve.Params().Name != "P-256" {
		return nil, ErrUnsupportedKeyType
	}

	deviceURI, err := url.Parse(fmt.Sprintf(
		"urn:knockgate:device:%d",
		config.ClientID,
	))
	if err != nil {
		return nil, err
	}

	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(validity)

	if notAfter.After(intermediate.Certificate.NotAfter) {
		notAfter = intermediate.Certificate.NotAfter
	}
	if !notAfter.After(now) {
		return nil, ErrInvalidValidityPeriod
	}

	serialNumber, err := generateDeviceSerialNumber()
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("KnockGate Device %d", config.ClientID),
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              nil,
		IPAddresses:           nil,
		URIs:                  []*url.URL{deviceURI},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}

	certificateDER, err := x509.CreateCertificate(
		rand.Reader,
		template,
		intermediate.Certificate,
		csr.PublicKey,
		intermediate.PrivateKey,
	)
	if err != nil {
		return nil, err
	}

	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, err
	}

	return &DeviceCertificate{
		ClientID:    config.ClientID,
		Certificate: certificate,
		IssuedAt:    now,
		ExpiresAt:   certificate.NotAfter,
	}, nil
}

func generateDeviceSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(
		big.NewInt(1),
		deviceCertificateMaxSerialBits,
	)

	serialNumber, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}

	if serialNumber.Sign() == 0 {
		serialNumber.SetInt64(1)
	}

	return serialNumber, nil
}
