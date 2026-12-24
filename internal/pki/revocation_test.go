package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestIsCertificateRevoked(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
	}

	crl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   big.NewInt(12345),
				RevocationTime: now.Add(-time.Minute),
			},
		},
	}

	revoked, err := IsCertificateRevoked(certificate, crl)

	if !revoked {
		t.Fatal("expected certificate to be revoked")
	}

	if !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("expected ErrCertificateRevoked, got %v", err)
	}
}

func TestIsCertificateNotRevoked(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
	}

	crl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   big.NewInt(67890),
				RevocationTime: now.Add(-time.Minute),
			},
		},
	}

	revoked, err := IsCertificateRevoked(certificate, crl)

	if revoked {
		t.Fatal("certificate must not be revoked")
	}

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestIsCertificateRevokedRejectsInvalidInput(t *testing.T) {
	now := time.Now().UTC()

	validCertificate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
	}

	validCRL := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}

	tests := []struct {
		name        string
		certificate *x509.Certificate
		crl         *x509.RevocationList
		target      error
	}{
		{
			name:   "nil certificate",
			crl:    validCRL,
			target: ErrInvalidCertificate,
		},
		{
			name:        "nil CRL",
			certificate: validCertificate,
			target:      ErrInvalidCRL,
		},
		{
			name: "nil serial",
			certificate: &x509.Certificate{
				SerialNumber: nil,
			},
			crl:    validCRL,
			target: ErrInvalidCertificate,
		},
		{
			name: "zero serial",
			certificate: &x509.Certificate{
				SerialNumber: big.NewInt(0),
			},
			crl:    validCRL,
			target: ErrInvalidCertificate,
		},
		{
			name:        "missing CRL number",
			certificate: validCertificate,
			crl: &x509.RevocationList{
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
			},
			target: ErrInvalidCRL,
		},
		{
			name:        "invalid CRL interval",
			certificate: validCertificate,
			crl: &x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now,
				NextUpdate: now,
			},
			target: ErrInvalidCRL,
		},
		{
			name:        "invalid revoked serial",
			certificate: validCertificate,
			crl: &x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now.Add(-time.Minute),
				NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{
					{
						SerialNumber: big.NewInt(0),
					},
				},
			},
			target: ErrInvalidCRL,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := IsCertificateRevoked(
				test.certificate,
				test.crl,
			)

			if !errors.Is(err, test.target) {
				t.Fatalf("expected error %v, got %v", test.target, err)
			}
		})
	}
}

func createRevocationTestDeviceCertificate(
	t *testing.T,
	issuer *CA,
) *x509.Certificate {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)
	if err != nil {
		t.Fatalf("failed to generate device key: %v", err)
	}

	csrDER, err := x509.CreateCertificateRequest(
		rand.Reader,
		&x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: "KnockGate Revocation Test Device",
			},
		},
		privateKey,
	)
	if err != nil {
		t.Fatalf("failed to create device CSR: %v", err)
	}

	result, err := IssueDeviceCertificate(
		issuer,
		csrDER,
		DeviceCertificateConfig{
			ClientID: 12345,
			Validity: DefaultDeviceValidity,
		},
	)
	if err != nil {
		t.Fatalf("failed to issue device certificate: %v", err)
	}

	return result.Certificate
}

func TestCheckCertificateRevocation(t *testing.T) {
	issuer := createRevocationTestCA(t)
	now := time.Now().UTC().Truncate(time.Second)

	certificate := createRevocationTestDeviceCertificate(t, issuer)

	der, err := CreateCRL(issuer, CRLConfig{
		Number:   big.NewInt(1),
		IssuedAt: now,
		Revoked: []RevokedCertificate{
			{
				SerialNumber:   new(big.Int).Set(certificate.SerialNumber),
				RevocationTime: now.Add(-time.Second),
				ReasonCode:     1,
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateCRL failed: %v", err)
	}

	err = CheckCertificateRevocation(
		certificate,
		der,
		issuer.Certificate,
		now,
	)

	if !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("expected ErrCertificateRevoked, got %v", err)
	}
}

func TestCheckCertificateRevocationRejectsMissingCRL(t *testing.T) {
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
	}

	err := CheckCertificateRevocation(
		certificate,
		nil,
		nil,
		time.Now(),
	)

	if !errors.Is(err, ErrInvalidCRL) {
		t.Fatalf("expected ErrInvalidCRL, got %v", err)
	}
}
