package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func createVerifyTestChain(t *testing.T) (*CA, *CA) {
	t.Helper()

	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root",
	})
	if err != nil {
		t.Fatalf("CreateRootCA failed: %v", err)
	}

	intermediate, err := CreateIntermediateCA(root, CAConfig{
		CommonName: "KnockGate Test Intermediate",
	})
	if err != nil {
		t.Fatalf("CreateIntermediateCA failed: %v", err)
	}

	return root, intermediate
}

func createVerifyTestCertificate(
	t *testing.T,
	intermediate *CA,
	clientID uint32,
) *x509.Certificate {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	csrTemplate := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "KnockGate Test Device",
		},
	}

	csrDER, err := x509.CreateCertificateRequest(
		rand.Reader,
		csrTemplate,
		privateKey,
	)
	if err != nil {
		t.Fatalf("CreateCertificateRequest failed: %v", err)
	}

	deviceCertificate, err := IssueDeviceCertificate(
		intermediate,
		csrDER,
		DeviceCertificateConfig{
			ClientID: clientID,
		},
	)
	if err != nil {
		t.Fatalf("IssueDeviceCertificate failed: %v", err)
	}

	return deviceCertificate.Certificate
}

func createVerifyTestConfig(
	root *CA,
	intermediate *CA,
	clientID uint32,
) VerifyConfig {
	return VerifyConfig{
		RootCA:         root.Certificate,
		IntermediateCA: intermediate.Certificate,
		ClientID:       clientID,
	}
}

func TestVerifyDeviceCertificate(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	const clientID uint32 = 123456789

	certificate := createVerifyTestCertificate(
		t,
		intermediate,
		clientID,
	)

	config := createVerifyTestConfig(
		root,
		intermediate,
		clientID,
	)

	if err := VerifyDeviceCertificate(certificate, config); err != nil {
		t.Fatalf("VerifyDeviceCertificate failed: %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsNilCertificate(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	err := VerifyDeviceCertificate(
		nil,
		createVerifyTestConfig(root, intermediate, 123),
	)

	if err != ErrInvalidCertificate {
		t.Fatalf("expected ErrInvalidCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsMissingCA(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 123)
	config.RootCA = nil

	err := VerifyDeviceCertificate(certificate, config)

	if err != ErrInvalidCA {
		t.Fatalf("expected ErrInvalidCA, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsInvalidClientID(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 0)

	err := VerifyDeviceCertificate(certificate, config)

	if err != ErrInvalidClientID {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsClientIDMismatch(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 456)

	err := VerifyDeviceCertificate(certificate, config)

	if err != ErrCertificateMismatch {
		t.Fatalf("expected ErrCertificateMismatch, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsExpiredCertificate(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 123)
	config.CurrentTime = certificate.NotAfter.Add(time.Second)

	err := VerifyDeviceCertificate(certificate, config)

	if err != ErrCertificateExpired {
		t.Fatalf("expected ErrCertificateExpired, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsNotYetValidCertificate(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 123)
	config.CurrentTime = certificate.NotBefore.Add(-time.Second)

	err := VerifyDeviceCertificate(certificate, config)

	if err != ErrCertificateNotYetValid {
		t.Fatalf("expected ErrCertificateNotYetValid, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsUntrustedRoot(t *testing.T) {
	_, intermediate := createVerifyTestChain(t)

	wrongRoot, err := CreateRootCA(CAConfig{
		CommonName: "Untrusted Test Root",
	})
	if err != nil {
		t.Fatalf("CreateRootCA failed: %v", err)
	}

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(wrongRoot, intermediate, 123)

	err = VerifyDeviceCertificate(certificate, config)

	if !isErrorOrWrapped(err, ErrUntrustedCertificate) {
		t.Fatalf("expected ErrUntrustedCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsWrongExtendedKeyUsage(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.ExtKeyUsage = []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth,
	}

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrInvalidCertificate {
		t.Fatalf("expected ErrInvalidCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsWrongURI(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate

	wrongURI, err := url.Parse("urn:knockgate:device:456")
	if err != nil {
		t.Fatalf("url.Parse failed: %v", err)
	}

	modified.URIs = []*url.URL{wrongURI}

	config := createVerifyTestConfig(root, intermediate, 123)

	err = VerifyDeviceCertificate(&modified, config)

	if err != ErrCertificateMismatch {
		t.Fatalf("expected ErrCertificateMismatch, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsUnsupportedKeyType(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.PublicKey = &struct{}{}

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrUnsupportedKeyType {
		t.Fatalf("expected ErrUnsupportedKeyType, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsCAAsDevice(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.IsCA = true

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrInvalidCertificate {
		t.Fatalf("expected ErrInvalidCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateUsesCurrentTime(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	config := createVerifyTestConfig(root, intermediate, 123)
	config.CurrentTime = certificate.NotBefore.Add(time.Minute)

	if err := VerifyDeviceCertificate(certificate, config); err != nil {
		t.Fatalf("verification at valid CurrentTime failed: %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsInvalidIntermediate(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modifiedIntermediate := *intermediate.Certificate
	modifiedIntermediate.IsCA = false

	config := createVerifyTestConfig(root, intermediate, 123)
	config.IntermediateCA = &modifiedIntermediate

	err := VerifyDeviceCertificate(certificate, config)

	if !isErrorOrWrapped(err, ErrUntrustedCertificate) {
		t.Fatalf("expected ErrUntrustedCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsEmptyURIList(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.URIs = nil

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrCertificateMismatch {
		t.Fatalf("expected ErrCertificateMismatch, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsAdditionalSAN(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.DNSNames = []string{"example.com"}

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrInvalidCertificate {
		t.Fatalf("expected ErrInvalidCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsNonDigitalSignatureKeyUsage(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.KeyUsage = x509.KeyUsageKeyEncipherment

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err != ErrInvalidCertificate {
		t.Fatalf("expected ErrInvalidCertificate, got %v", err)
	}
}

func TestVerifyDeviceCertificateRejectsNonPositiveSerial(t *testing.T) {
	root, intermediate := createVerifyTestChain(t)

	certificate := createVerifyTestCertificate(t, intermediate, 123)

	modified := *certificate
	modified.SerialNumber = big.NewInt(0)

	config := createVerifyTestConfig(root, intermediate, 123)

	err := VerifyDeviceCertificate(&modified, config)

	if err == nil {
		t.Fatal("expected verification to fail for zero serial number")
	}
}
