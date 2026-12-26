package securestore

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestAESGCMProtectorRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, AES256KeySize)
	protector, err := NewAESGCMProtector(key)
	if err != nil {
		t.Fatalf("NewAESGCMProtector() error = %v", err)
	}

	plaintext := []byte("knockgate-device-secret")
	aad := []byte("device:1234")
	value, err := protector.Protect(context.Background(), plaintext, aad)
	if err != nil {
		t.Fatalf("Protect() error = %v", err)
	}
	if bytes.Equal(value.Ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}

	actual, err := protector.Unprotect(context.Background(), value, aad)
	if err != nil {
		t.Fatalf("Unprotect() error = %v", err)
	}
	if !bytes.Equal(actual, plaintext) {
		t.Fatal("decrypted plaintext does not match")
	}
}

func TestAESGCMProtectorAuthenticatesAssociatedData(t *testing.T) {
	key := bytes.Repeat([]byte{0x24}, AES256KeySize)
	protector, err := NewAESGCMProtector(key)
	if err != nil {
		t.Fatal(err)
	}

	value, err := protector.Protect(context.Background(), []byte("secret"), []byte("device:1"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = protector.Unprotect(context.Background(), value, []byte("device:2"))
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Unprotect() error = %v, want ErrAuthentication", err)
	}
}

func TestNewAESGCMProtectorRejectsInvalidKeyLength(t *testing.T) {
	_, err := NewAESGCMProtector(make([]byte, AES256KeySize-1))
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewAESGCMProtector() error = %v, want ErrInvalidKey", err)
	}
}

func TestAESGCMProtectorCloseDisablesOperations(t *testing.T) {
	protector, err := NewAESGCMProtector(bytes.Repeat([]byte{0x11}, AES256KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if err := protector.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := protector.Protect(context.Background(), []byte("secret"), nil); !errors.Is(err, ErrProtectorClosed) {
		t.Fatalf("Protect() error = %v, want ErrProtectorClosed", err)
	}
}
