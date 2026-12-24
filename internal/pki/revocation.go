package pki

import (
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"
)

const (
	DefaultCRLValidity = 24 * time.Hour
	MaxCRLValidity     = 7 * 24 * time.Hour
)

type RevokedCertificate struct {
	SerialNumber   *big.Int
	RevocationTime time.Time
	ReasonCode     int
}

type CRLConfig struct {
	Number   *big.Int
	Validity time.Duration
	IssuedAt time.Time
	Revoked  []RevokedCertificate
}

func CreateCRL(
	issuer *CA,
	config CRLConfig,
) ([]byte, error) {
	if !isValidCA(issuer) {
		return nil, ErrInvalidCA
	}

	if issuer.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, ErrInvalidCA
	}

	if config.Number == nil ||
		config.Number.Sign() <= 0 ||
		config.Number.BitLen() > maxSerialBits {
		return nil, ErrInvalidCRL
	}

	validity := config.Validity
	if validity == 0 {
		validity = DefaultCRLValidity
	}

	if validity <= 0 || validity > MaxCRLValidity {
		return nil, ErrInvalidValidityPeriod
	}

	now := config.IssuedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if now.Before(issuer.Certificate.NotBefore) ||
		!now.Before(issuer.Certificate.NotAfter) {
		return nil, ErrInvalidCA
	}

	nextUpdate := now.Add(validity)
	if nextUpdate.After(issuer.Certificate.NotAfter) {
		nextUpdate = issuer.Certificate.NotAfter
	}

	entries := make(
		[]x509.RevocationListEntry,
		0,
		len(config.Revoked),
	)

	seen := make(map[string]struct{}, len(config.Revoked))

	for _, revoked := range config.Revoked {
		if revoked.SerialNumber == nil ||
			revoked.SerialNumber.Sign() <= 0 ||
			revoked.SerialNumber.BitLen() > maxSerialBits {
			return nil, ErrInvalidCRL
		}

		serialKey := revoked.SerialNumber.String()

		if _, exists := seen[serialKey]; exists {
			return nil, ErrInvalidCRL
		}

		seen[serialKey] = struct{}{}

		revocationTime := revoked.RevocationTime

		if revocationTime.IsZero() ||
			revocationTime.After(now) {
			return nil, ErrInvalidCRL
		}

		// Reason code 7 is unused.
		// Reason code 8 is reserved for delta CRLs.
		if revoked.ReasonCode < 0 ||
			revoked.ReasonCode > 10 ||
			revoked.ReasonCode == 7 ||
			revoked.ReasonCode == 8 {
			return nil, ErrInvalidCRL
		}

		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   new(big.Int).Set(revoked.SerialNumber),
			RevocationTime: revocationTime,
			ReasonCode:     revoked.ReasonCode,
		})
	}

	template := &x509.RevocationList{
		Number:                    new(big.Int).Set(config.Number),
		ThisUpdate:                now,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}

	der, err := x509.CreateRevocationList(
		rand.Reader,
		template,
		issuer.Certificate,
		issuer.PrivateKey,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: failed to create CRL: %v",
			ErrInvalidCRL,
			err,
		)
	}

	return der, nil
}

func VerifyCRL(
	crlDER []byte,
	issuer *x509.Certificate,
	currentTime time.Time,
) (*x509.RevocationList, error) {
	if len(crlDER) == 0 {
		return nil, ErrInvalidCRL
	}

	if issuer == nil ||
		!issuer.IsCA ||
		!issuer.BasicConstraintsValid ||
		issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, ErrInvalidCA
	}

	now := currentTime
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// The issuing CA must itself be valid.
	if now.Before(issuer.NotBefore) ||
		!now.Before(issuer.NotAfter) {
		return nil, ErrInvalidCA
	}

	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid CRL encoding: %v",
			ErrInvalidCRL,
			err,
		)
	}

	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf(
			"%w: invalid CRL signature: %v",
			ErrInvalidCRL,
			err,
		)
	}

	if crl.Number == nil ||
		crl.Number.Sign() <= 0 ||
		crl.Number.BitLen() > maxSerialBits {
		return nil, ErrInvalidCRL
	}

	if crl.ThisUpdate.IsZero() ||
		crl.NextUpdate.IsZero() ||
		!crl.NextUpdate.After(crl.ThisUpdate) {
		return nil, ErrInvalidCRL
	}

	if crl.NextUpdate.Sub(crl.ThisUpdate) > MaxCRLValidity {
		return nil, ErrInvalidCRL
	}

	if now.Before(crl.ThisUpdate) ||
		!now.Before(crl.NextUpdate) {
		return nil, ErrCRLExpired
	}

	if crl.NextUpdate.After(issuer.NotAfter) {
		return nil, ErrInvalidCRL
	}

	if len(crl.AuthorityKeyId) > 0 &&
		len(issuer.SubjectKeyId) > 0 &&
		string(crl.AuthorityKeyId) != string(issuer.SubjectKeyId) {
		return nil, ErrInvalidCRL
	}

	seen := make(map[string]struct{}, len(crl.RevokedCertificateEntries))

	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber == nil ||
			entry.SerialNumber.Sign() <= 0 ||
			entry.SerialNumber.BitLen() > maxSerialBits ||
			entry.RevocationTime.IsZero() ||
			entry.RevocationTime.After(crl.ThisUpdate) {
			return nil, ErrInvalidCRL
		}

		serialKey := entry.SerialNumber.String()

		if _, exists := seen[serialKey]; exists {
			return nil, ErrInvalidCRL
		}

		seen[serialKey] = struct{}{}

		if entry.ReasonCode < 0 ||
			entry.ReasonCode > 10 ||
			entry.ReasonCode == 7 ||
			entry.ReasonCode == 8 {
			return nil, ErrInvalidCRL
		}
	}

	return crl, nil
}
