package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"time"
)

const (
	caClockSkew   = 5 * time.Minute
	maxSerialBits = 159
)

func CreateRootCA(config CAConfig) (*CA, error) {
	commonName := strings.TrimSpace(config.CommonName)
	if commonName == "" {
		return nil, ErrInvalidCA
	}

	validity := config.Validity
	if validity == 0 {
		validity = DefaultRootValidity
	}
	if validity < time.Hour {
		return nil, ErrInvalidValidityPeriod
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             now.Add(-caClockSkew),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		MaxPathLenZero:        false,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}

	certificateDER, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&privateKey.PublicKey,
		privateKey,
	)
	if err != nil {
		return nil, err
	}

	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, err
	}

	return &CA{
		Certificate: certificate,
		PrivateKey:  privateKey,
	}, nil
}

func CreateIntermediateCARequest(config CAConfig) (*IntermediateCARequest, error) {
	commonName := strings.TrimSpace(config.CommonName)
	if commonName == "" {
		return nil, ErrInvalidCA
	}
	validity := config.Validity
	if validity == 0 {
		validity = DefaultIntermediateValidity
	}
	if validity < time.Hour {
		return nil, ErrInvalidValidityPeriod
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, privateKey)
	if err != nil {
		return nil, err
	}
	return &IntermediateCARequest{CSRDER: csrDER, PrivateKey: privateKey}, nil
}

// SignIntermediateCSR is intended to run in the offline Root CA environment.
// The online KnockGate Core must not receive the Root CA private key.
func SignIntermediateCSR(root *CA, csrDER []byte, config CAConfig) ([]byte, error) {
	if !isValidCA(root) || root.Certificate.CheckSignatureFrom(root.Certificate) != nil {
		return nil, ErrInvalidCA
	}
	commonName := strings.TrimSpace(config.CommonName)
	if commonName == "" {
		return nil, ErrInvalidCA
	}
	validity := config.Validity
	if validity == 0 {
		validity = DefaultIntermediateValidity
	}
	if validity < time.Hour {
		return nil, ErrInvalidValidityPeriod
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrInvalidCSR
	}
	publicKey, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve.Params().Name != "P-256" {
		return nil, ErrUnsupportedKeyType
	}
	if strings.TrimSpace(csr.Subject.CommonName) != commonName {
		return nil, ErrInvalidCSR
	}

	now := time.Now().UTC()
	if now.Before(root.Certificate.NotBefore) || !now.Before(root.Certificate.NotAfter) {
		return nil, ErrInvalidCA
	}
	notAfter := now.Add(validity)
	if notAfter.After(root.Certificate.NotAfter) {
		notAfter = root.Certificate.NotAfter
	}
	if !notAfter.After(now) {
		return nil, ErrInvalidValidityPeriod
	}
	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-caClockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		AuthorityKeyId:        root.Certificate.SubjectKeyId,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	return x509.CreateCertificate(rand.Reader, template, root.Certificate, csr.PublicKey, root.PrivateKey)
}

func CompleteIntermediateCA(
	request *IntermediateCARequest,
	certificateDER []byte,
	rootCertificate *x509.Certificate,
) (*CA, error) {
	if request == nil || request.PrivateKey == nil || len(certificateDER) == 0 || rootCertificate == nil {
		return nil, ErrInvalidCA
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, ErrInvalidCA
	}
	csr, err := x509.ParseCertificateRequest(request.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrInvalidCSR
	}
	requestPublicKey, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || !requestPublicKey.Equal(&request.PrivateKey.PublicKey) ||
		strings.TrimSpace(csr.Subject.CommonName) != certificate.Subject.CommonName {
		return nil, ErrInvalidCA
	}
	if err := certificate.CheckSignatureFrom(rootCertificate); err != nil {
		return nil, ErrInvalidCA
	}
	if !certificate.IsCA || !certificate.BasicConstraintsValid ||
		certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
		certificate.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		certificate.MaxPathLen != 0 || !certificate.MaxPathLenZero {
		return nil, ErrInvalidCA
	}
	publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(&request.PrivateKey.PublicKey) {
		return nil, ErrInvalidCA
	}
	return &CA{Certificate: certificate, PrivateKey: request.PrivateKey}, nil
}

// CreateIntermediateCA is a convenience helper for tests and offline tooling.
// Production Core deployments must use the CSR workflow so the Root CA private
// key remains outside the running server.
func CreateIntermediateCA(root *CA, config CAConfig) (*CA, error) {
	if !isValidCA(root) {
		return nil, ErrInvalidCA
	}
	request, err := CreateIntermediateCARequest(config)
	if err != nil {
		return nil, err
	}
	certificateDER, err := SignIntermediateCSR(root, request.CSRDER, config)
	if err != nil {
		return nil, err
	}
	return CompleteIntermediateCA(request, certificateDER, root.Certificate)
}

func isValidCA(ca *CA) bool {
	if ca == nil || ca.Certificate == nil || ca.PrivateKey == nil {
		return false
	}

	if !ca.Certificate.IsCA ||
		!ca.Certificate.BasicConstraintsValid ||
		ca.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return false
	}

	publicKey, ok := ca.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false
	}

	return publicKey.Equal(&ca.PrivateKey.PublicKey)
}

func generateSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), maxSerialBits)

	serialNumber, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}

	if serialNumber.Sign() == 0 {
		serialNumber.SetInt64(1)
	}

	return serialNumber, nil
}
