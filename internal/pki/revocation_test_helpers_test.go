package pki

import "testing"

func createRevocationTestCA(t *testing.T) *CA {
	t.Helper()

	root, err := CreateRootCA(CAConfig{
		CommonName: "KnockGate Test Root CA",
	})
	if err != nil {
		t.Fatalf("failed to create root CA: %v", err)
	}

	intermediate, err := CreateIntermediateCA(root, CAConfig{
		CommonName: "KnockGate Test Intermediate CA",
	})
	if err != nil {
		t.Fatalf("failed to create intermediate CA: %v", err)
	}

	return intermediate
}
