package pki

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestVerifyCRLRejectsExpiredIssuer(t *testing.T) {
	issuer := createRevocationTestCA(t)
	now := time.Now().UTC().Truncate(time.Second)

	crlDER, err := CreateCRL(issuer, CRLConfig{
		Number:   big.NewInt(1),
		IssuedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateCRL failed: %v", err)
	}

	expiredIssuer := *issuer.Certificate
	expiredIssuer.NotAfter = now.Add(-time.Hour)

	_, err = VerifyCRL(crlDER, &expiredIssuer, now)

	if !errors.Is(err, ErrInvalidCA) {
		t.Fatalf("expected ErrInvalidCA, got %v", err)
	}
}

func TestVerifyCRLRejectsExcessiveValidity(t *testing.T) {
	issuer := createRevocationTestCA(t)
	now := time.Now().UTC().Truncate(time.Second)

	template := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(8 * 24 * time.Hour),
	}

	crlDER, err := x509.CreateRevocationList(
		rand.Reader,
		template,
		issuer.Certificate,
		issuer.PrivateKey,
	)
	if err != nil {
		t.Fatalf("failed to create test CRL: %v", err)
	}

	_, err = VerifyCRL(crlDER, issuer.Certificate, now)

	if !errors.Is(err, ErrInvalidCRL) {
		t.Fatalf("expected ErrInvalidCRL, got %v", err)
	}
}

func TestCheckCertificateRevocationRejectsWrongIssuer(t *testing.T) {
	issuerA := createRevocationTestCA(t)
	issuerB := createRevocationTestCA(t)

	now := time.Now().UTC().Truncate(time.Second)

	certificate := createRevocationTestDeviceCertificate(t, issuerA)

	crlDER, err := CreateCRL(issuerB, CRLConfig{
		Number:   big.NewInt(1),
		IssuedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateCRL failed: %v", err)
	}

	err = CheckCertificateRevocation(
		certificate,
		crlDER,
		issuerB.Certificate,
		now,
	)

	if !errors.Is(err, ErrCertificateMismatch) {
		t.Fatalf("expected ErrCertificateMismatch, got %v", err)
	}
}
