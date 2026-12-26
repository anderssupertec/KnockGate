package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"
)

func TestCreateRootCA(t *testing.T) {
	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	if root == nil || root.Certificate == nil || root.PrivateKey == nil {
		t.Fatal("CreateRootCA() returned incomplete CA")
	}

	if !root.Certificate.IsCA {
		t.Fatal("root certificate is not a CA")
	}

	if root.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("root certificate cannot sign certificates")
	}

	if err := root.Certificate.CheckSignatureFrom(root.Certificate); err != nil {
		t.Fatalf("root certificate is not self-signed: %v", err)
	}

	if root.Certificate.SubjectKeyId == nil {
		t.Fatal("root certificate has no SubjectKeyId")
	}

	if !root.Certificate.PublicKey.(*ecdsa.PublicKey).Equal(
		&root.PrivateKey.PublicKey,
	) {
		t.Fatal("root public and private keys do not match")
	}
}

func TestCreateRootCARejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		config CAConfig
	}{
		{
			name: "empty common name",
			config: CAConfig{
				CommonName: "",
			},
		},
		{
			name: "whitespace common name",
			config: CAConfig{
				CommonName: "   ",
			},
		},
		{
			name: "too short validity",
			config: CAConfig{
				CommonName: "Test Root CA",
				Validity:   time.Minute,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root, err := CreateRootCA(test.config)
			if err == nil {
				t.Fatal("expected an error")
			}
			if root != nil {
				t.Fatal("expected nil CA")
			}
		})
	}
}

func TestCreateIntermediateCA(t *testing.T) {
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

	if intermediate == nil ||
		intermediate.Certificate == nil ||
		intermediate.PrivateKey == nil {
		t.Fatal("CreateIntermediateCA() returned incomplete CA")
	}

	if !intermediate.Certificate.IsCA {
		t.Fatal("intermediate certificate is not a CA")
	}

	if intermediate.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("intermediate certificate cannot sign certificates")
	}

	if intermediate.Certificate.MaxPathLen != 0 ||
		!intermediate.Certificate.MaxPathLenZero {
		t.Fatal("intermediate CA path length is not restricted to zero")
	}

	if err := intermediate.Certificate.CheckSignatureFrom(
		root.Certificate,
	); err != nil {
		t.Fatalf("intermediate certificate signature is invalid: %v", err)
	}

	if intermediate.Certificate.AuthorityKeyId == nil {
		t.Fatal("intermediate certificate has no AuthorityKeyId")
	}

	if !intermediate.Certificate.PublicKey.(*ecdsa.PublicKey).Equal(
		&intermediate.PrivateKey.PublicKey,
	) {
		t.Fatal("intermediate public and private keys do not match")
	}

	roots := x509.NewCertPool()
	roots.AddCert(root.Certificate)

	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate.Certificate)

	_, err = intermediate.Certificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		t.Fatalf("certificate chain verification failed: %v", err)
	}
}

func TestCreateIntermediateCARejectsInvalidRoot(t *testing.T) {
	_, err := CreateIntermediateCA(nil, CAConfig{
		CommonName: "Test Intermediate CA",
	})
	if err == nil {
		t.Fatal("expected an error for nil root")
	}

	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	invalidRoot := &CA{
		Certificate: root.Certificate,
		PrivateKey:  wrongKey,
	}

	_, err = CreateIntermediateCA(invalidRoot, CAConfig{
		CommonName: "Test Intermediate CA",
	})
	if err == nil {
		t.Fatal("expected an error for mismatched root key")
	}
}

func TestCreateIntermediateCARejectsInvalidConfig(t *testing.T) {
	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	tests := []struct {
		name   string
		config CAConfig
	}{
		{
			name: "empty common name",
			config: CAConfig{
				CommonName: "",
			},
		},
		{
			name: "too short validity",
			config: CAConfig{
				CommonName: "Test Intermediate CA",
				Validity:   time.Minute,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			intermediate, err := CreateIntermediateCA(root, test.config)
			if err == nil {
				t.Fatal("expected an error")
			}
			if intermediate != nil {
				t.Fatal("expected nil CA")
			}
		})
	}
}

func TestCreateIntermediateCADoesNotOutliveRoot(t *testing.T) {
	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Short-Lived Root CA",
		Validity:   2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateRootCA() error = %v", err)
	}

	intermediate, err := CreateIntermediateCA(root, CAConfig{
		CommonName: "KnockGate Test Intermediate CA",
		Validity:   24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateIntermediateCA() error = %v", err)
	}

	if intermediate.Certificate.NotAfter.After(root.Certificate.NotAfter) {
		t.Fatal("intermediate certificate outlives root certificate")
	}
}

func TestOfflineIntermediateCAWorkflow(t *testing.T) {
	root, err := CreateRootCA(CAConfig{CommonName: "KnockGate Offline Root CA"})
	if err != nil {
		t.Fatal(err)
	}

	config := CAConfig{
		CommonName: "KnockGate Online Intermediate CA",
		Validity:   30 * 24 * time.Hour,
	}
	request, err := CreateIntermediateCARequest(config)
	if err != nil {
		t.Fatalf("CreateIntermediateCARequest() error = %v", err)
	}

	certificateDER, err := SignIntermediateCSR(root, request.CSRDER, config)
	if err != nil {
		t.Fatalf("SignIntermediateCSR() error = %v", err)
	}

	intermediate, err := CompleteIntermediateCA(request, certificateDER, root.Certificate)
	if err != nil {
		t.Fatalf("CompleteIntermediateCA() error = %v", err)
	}
	if !intermediate.Certificate.IsCA {
		t.Fatal("completed intermediate certificate is not a CA")
	}
	if err := intermediate.Certificate.CheckSignatureFrom(root.Certificate); err != nil {
		t.Fatalf("intermediate certificate is not signed by Root CA: %v", err)
	}
}

func TestCompleteIntermediateCARejectsMismatchedPrivateKey(t *testing.T) {
	root, err := CreateRootCA(CAConfig{CommonName: "KnockGate Offline Root CA"})
	if err != nil {
		t.Fatal(err)
	}
	config := CAConfig{CommonName: "KnockGate Online Intermediate CA"}
	request, err := CreateIntermediateCARequest(config)
	if err != nil {
		t.Fatal(err)
	}
	certificateDER, err := SignIntermediateCSR(root, request.CSRDER, config)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request.PrivateKey = wrongKey
	if _, err := CompleteIntermediateCA(request, certificateDER, root.Certificate); err == nil {
		t.Fatal("CompleteIntermediateCA() accepted a mismatched private key")
	}
}
