package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func createTestIntermediate(t *testing.T) *CA {
	t.Helper()

	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	intermediate, err := CreateIntermediateCA(root, CAConfig{
		CommonName: "KnockGate Test Intermediate CA",
	})
	if err != nil {
		t.Fatalf("CreateIntermediateCA() error = %v", err)
	}

	return intermediate
}

func createTestCSR(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	deviceURI, err := url.Parse("urn:knockgate:device:999999")
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "Untrusted Device Name",
		},
		DNSNames: []string{"attacker.example"},
		URIs:     []*url.URL{deviceURI},
	}, privateKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest() error = %v", err)
	}

	return csrDER, privateKey
}

func TestIssueDeviceCertificate(t *testing.T) {
	intermediate := createTestIntermediate(t)
	csrDER, privateKey := createTestCSR(t)

	const clientID uint32 = 123456789

	device, err := IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: clientID,
		},
	)
	if err != nil {
		t.Fatalf("IssueDeviceCertificate() error = %v", err)
	}

	if device == nil || device.Certificate == nil {
		t.Fatal("IssueDeviceCertificate() returned incomplete certificate")
	}

	if device.ClientID != clientID {
		t.Fatalf("ClientID = %d, want %d", device.ClientID, clientID)
	}

	certificate := device.Certificate

	if certificate.IsCA {
		t.Fatal("device certificate must not be a CA")
	}

	if certificate.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("KeyUsage = %v, want DigitalSignature", certificate.KeyUsage)
	}

	if len(certificate.ExtKeyUsage) != 1 ||
		certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("unexpected ExtKeyUsage: %v", certificate.ExtKeyUsage)
	}

	if len(certificate.URIs) != 1 {
		t.Fatalf("URI SAN count = %d, want 1", len(certificate.URIs))
	}

	expectedURI := fmt.Sprintf("urn:knockgate:device:%d", clientID)
	if certificate.URIs[0].String() != expectedURI {
		t.Fatalf("URI SAN = %q, want %q", certificate.URIs[0], expectedURI)
	}

	if len(certificate.DNSNames) != 0 {
		t.Fatalf("unexpected DNS SAN values: %v", certificate.DNSNames)
	}

	if len(certificate.IPAddresses) != 0 {
		t.Fatalf("unexpected IP SAN values: %v", certificate.IPAddresses)
	}

	if certificate.Subject.CommonName != fmt.Sprintf(
		"KnockGate Device %d",
		clientID,
	) {
		t.Fatalf("unexpected CommonName: %q", certificate.Subject.CommonName)
	}

	if !certificate.PublicKey.(*ecdsa.PublicKey).Equal(&privateKey.PublicKey) {
		t.Fatal("device certificate public key does not match CSR key")
	}

	if !device.IssuedAt.Equal(device.IssuedAt.UTC()) {
		t.Fatal("IssuedAt is not UTC")
	}

	if !device.ExpiresAt.Equal(certificate.NotAfter) {
		t.Fatal("ExpiresAt does not match certificate NotAfter")
	}

	if device.ExpiresAt.Sub(device.IssuedAt) > MaxDeviceValidity {
		t.Fatal("device certificate exceeds maximum validity")
	}

	if err := certificate.CheckSignatureFrom(intermediate.Certificate); err != nil {
		t.Fatalf("device certificate signature is invalid: %v", err)
	}
}

func TestIssueDeviceCertificateVerifiesChain(t *testing.T) {
	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	intermediate, err := CreateIntermediateCA(root, CAConfig{
		CommonName: "KnockGate Test Intermediate CA",
	})
	if err != nil {
		t.Fatalf("CreateIntermediateCA() error = %v", err)
	}

	csrDER, _ := createTestCSR(t)

	device, err := IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: 42,
		},
	)
	if err != nil {
		t.Fatalf("IssueDeviceCertificate() error = %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root.Certificate)

	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate.Certificate)

	_, err = device.Certificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatalf("device certificate chain verification failed: %v", err)
	}
}

func TestIssueDeviceCertificateRejectsInvalidInput(t *testing.T) {
	intermediate := createTestIntermediate(t)
	csrDER, _ := createTestCSR(t)

	tests := []struct {
		name   string
		ca     *CA
		csr    []byte
		config DeviceCertificateConfig
		want   error
	}{
		{
			name: "nil intermediate",
			ca:   nil,
			csr:  csrDER,
			config: DeviceCertificateConfig{
				ClientID: 1,
			},
			want: ErrInvalidCA,
		},
		{
			name: "zero client ID",
			ca:   intermediate,
			csr:  csrDER,
			config: DeviceCertificateConfig{
				ClientID: 0,
			},
			want: ErrInvalidClientID,
		},
		{
			name: "invalid CSR",
			ca:   intermediate,
			csr:  []byte("invalid CSR"),
			config: DeviceCertificateConfig{
				ClientID: 1,
			},
			want: ErrInvalidCSR,
		},
		{
			name: "validity below minimum",
			ca:   intermediate,
			csr:  csrDER,
			config: DeviceCertificateConfig{
				ClientID: 1,
				Validity: MinDeviceValidity - time.Second,
			},
			want: ErrInvalidValidityPeriod,
		},
		{
			name: "validity above maximum",
			ca:   intermediate,
			csr:  csrDER,
			config: DeviceCertificateConfig{
				ClientID: 1,
				Validity: MaxDeviceValidity + time.Second,
			},
			want: ErrInvalidValidityPeriod,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			device, err := IssueDeviceCertificate(
				test.ca,
				test.csr,
				test.config,
			)

			if err == nil {
				t.Fatal("expected an error")
			}

			if test.want != nil && !isErrorOrWrapped(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			if device != nil {
				t.Fatal("expected nil device certificate")
			}
		})
	}
}

func TestIssueDeviceCertificateRejectsInvalidCSRSignature(t *testing.T) {
	intermediate := createTestIntermediate(t)
	csrDER, _ := createTestCSR(t)

	tamperedCSR := append([]byte(nil), csrDER...)
	tamperedCSR[len(tamperedCSR)-1] ^= 0x01

	_, err := IssueDeviceCertificate(
		intermediate,
		tamperedCSR,
		DeviceCertificateConfig{
			ClientID: 123,
		},
	)

	if err == nil {
		t.Fatal("expected an error for invalid CSR signature")
	}

	if !isErrorOrWrapped(err, ErrInvalidCSR) {
		t.Fatalf("error = %v, want ErrInvalidCSR", err)
	}
}

func TestIssueDeviceCertificateRejectsUnsupportedKey(t *testing.T) {
	intermediate := createTestIntermediate(t)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "Unsupported Device",
		},
	}, privateKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest() error = %v", err)
	}

	_, err = IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: 123,
		},
	)

	if err != ErrUnsupportedKeyType {
		t.Fatalf("error = %v, want ErrUnsupportedKeyType", err)
	}
}

func TestIssueDeviceCertificateDoesNotTrustCSRIdentity(t *testing.T) {
	intermediate := createTestIntermediate(t)
	csrDER, _ := createTestCSR(t)

	const clientID uint32 = 777

	device, err := IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: clientID,
		},
	)
	if err != nil {
		t.Fatalf("IssueDeviceCertificate() error = %v", err)
	}

	expectedURI := fmt.Sprintf("urn:knockgate:device:%d", clientID)

	if len(device.Certificate.URIs) != 1 ||
		device.Certificate.URIs[0].String() != expectedURI {
		t.Fatal("certificate identity was not derived from trusted ClientID")
	}

	for _, dnsName := range device.Certificate.DNSNames {
		if dnsName == "attacker.example" {
			t.Fatal("untrusted DNS name from CSR was copied into certificate")
		}
	}

	if device.Certificate.Subject.CommonName == "Untrusted Device Name" {
		t.Fatal("untrusted CommonName from CSR was copied into certificate")
	}
}

func TestIssueDeviceCertificateSerialNumber(t *testing.T) {
	intermediate := createTestIntermediate(t)
	csrDER, _ := createTestCSR(t)

	device, err := IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: 123,
		},
	)
	if err != nil {
		t.Fatalf("IssueDeviceCertificate() error = %v", err)
	}

	serial := device.Certificate.SerialNumber

	if serial == nil || serial.Sign() <= 0 {
		t.Fatal("certificate serial number must be positive")
	}

	if serial.BitLen() > 159 {
		t.Fatalf("serial number is too large: %d bits", serial.BitLen())
	}

	if _, err := asn1.Marshal(serial); err != nil {
		t.Fatalf("serial number cannot be encoded: %v", err)
	}

	if serial.Cmp(big.NewInt(0)) == 0 {
		t.Fatal("certificate serial number must not be zero")
	}
}

func isErrorOrWrapped(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}

		unwrapper, ok := err.(interface {
			Unwrap() error
		})
		if !ok {
			return false
		}

		err = unwrapper.Unwrap()
	}

	return false
}
