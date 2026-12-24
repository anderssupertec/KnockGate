package pki

import (
	"crypto/x509"
	"math/big"
	"time"
)

// IsCertificateRevoked checks the serial number against a parsed CRL.
//
// The caller must verify the CRL signature, issuer and validity
// using VerifyCRL before calling this function.
func IsCertificateRevoked(
	certificate *x509.Certificate,
	crl *x509.RevocationList,
) (bool, error) {
	if certificate == nil {
		return false, ErrInvalidCertificate
	}

	if certificate.SerialNumber == nil ||
		certificate.SerialNumber.Sign() <= 0 {
		return false, ErrInvalidCertificate
	}

	if crl == nil {
		return false, ErrInvalidCRL
	}

	if crl.Number == nil ||
		crl.Number.Sign() <= 0 ||
		crl.Number.BitLen() > maxSerialBits ||
		crl.ThisUpdate.IsZero() ||
		crl.NextUpdate.IsZero() ||
		!crl.NextUpdate.After(crl.ThisUpdate) {
		return false, ErrInvalidCRL
	}

	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber == nil ||
			entry.SerialNumber.Sign() <= 0 ||
			entry.SerialNumber.BitLen() > maxSerialBits {
			return false, ErrInvalidCRL
		}

		if entry.SerialNumber.Cmp(certificate.SerialNumber) == 0 {
			return true, ErrCertificateRevoked
		}
	}

	return false, nil
}

func CheckCertificateRevocation(
	certificate *x509.Certificate,
	crlDER []byte,
	issuer *x509.Certificate,
	currentTime time.Time,
) error {
	if certificate == nil {
		return ErrInvalidCertificate
	}

	if len(crlDER) == 0 {
		return ErrInvalidCRL
	}

	if issuer == nil {
		return ErrInvalidCA
	}

	// Ensure that the certificate was signed directly by this issuer.
	if err := certificate.CheckSignatureFrom(issuer); err != nil {
		return ErrCertificateMismatch
	}

	crl, err := VerifyCRL(crlDER, issuer, currentTime)
	if err != nil {
		return err
	}

	revoked, err := IsCertificateRevoked(certificate, crl)
	if err != nil {
		return err
	}

	if revoked {
		return ErrCertificateRevoked
	}

	return nil
}

func containsSerialNumber(
	serialNumbers []*big.Int,
	target *big.Int,
) bool {
	for _, serial := range serialNumbers {
		if serial != nil && serial.Cmp(target) == 0 {
			return true
		}
	}

	return false
}
