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

func CreateIntermediateCA(root *CA, config CAConfig) (*CA, error) {
	if !isValidCA(root) {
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

	now := time.Now().UTC()
	if now.Before(root.Certificate.NotBefore) ||
		!now.Before(root.Certificate.NotAfter) {
		return nil, ErrInvalidCA
	}

	notAfter := now.Add(validity)
	if notAfter.After(root.Certificate.NotAfter) {
		notAfter = root.Certificate.NotAfter
	}
	if !notAfter.After(now) {
		return nil, ErrInvalidValidityPeriod
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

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
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		AuthorityKeyId:        root.Certificate.SubjectKeyId,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}

	certificateDER, err := x509.CreateCertificate(
		rand.Reader,
		template,
		root.Certificate,
		&privateKey.PublicKey,
		root.PrivateKey,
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
