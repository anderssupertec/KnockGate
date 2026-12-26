package securestore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

const (
	AES256GCMVersion uint32 = 1
	AES256KeySize           = 32
)

var (
	ErrInvalidKey        = errors.New("invalid secret protection key")
	ErrInvalidValue      = errors.New("invalid encrypted secret")
	ErrUnsupportedFormat = errors.New("unsupported encrypted secret format")
	ErrAuthentication    = errors.New("secret authentication failed")
	ErrProtectorClosed   = errors.New("secret protector is closed")
)

type EncryptedValue struct {
	Version    uint32
	Nonce      []byte
	Ciphertext []byte
}

type Protector interface {
	Protect(ctx context.Context, plaintext, associatedData []byte) (EncryptedValue, error)
	Unprotect(ctx context.Context, value EncryptedValue, associatedData []byte) ([]byte, error)
}

// AESGCMProtector encrypts application secrets with a 256-bit master key.
// The caller must obtain and persist that key using an operating-system
// protected key provider. This type deliberately does not persist the key.
type AESGCMProtector struct {
	mu     sync.RWMutex
	key    [AES256KeySize]byte
	closed bool
}

func NewAESGCMProtector(masterKey []byte) (*AESGCMProtector, error) {
	if len(masterKey) != AES256KeySize {
		return nil, ErrInvalidKey
	}

	protector := &AESGCMProtector{}
	copy(protector.key[:], masterKey)
	return protector, nil
}

func (p *AESGCMProtector) Protect(
	ctx context.Context,
	plaintext []byte,
	associatedData []byte,
) (EncryptedValue, error) {
	if err := validateContext(ctx); err != nil {
		return EncryptedValue{}, err
	}
	if p == nil {
		return EncryptedValue{}, ErrInvalidKey
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return EncryptedValue{}, ErrProtectorClosed
	}
	if len(plaintext) == 0 {
		return EncryptedValue{}, ErrInvalidValue
	}

	aead, err := p.newAEAD()
	if err != nil {
		return EncryptedValue{}, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedValue{}, fmt.Errorf("cannot generate secret nonce: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, associatedData)
	return EncryptedValue{
		Version:    AES256GCMVersion,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

func (p *AESGCMProtector) Unprotect(
	ctx context.Context,
	value EncryptedValue,
	associatedData []byte,
) ([]byte, error) {
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, ErrInvalidKey
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return nil, ErrProtectorClosed
	}
	if value.Version != AES256GCMVersion {
		return nil, ErrUnsupportedFormat
	}

	aead, err := p.newAEAD()
	if err != nil {
		return nil, err
	}
	if len(value.Nonce) != aead.NonceSize() || len(value.Ciphertext) < aead.Overhead() {
		return nil, ErrInvalidValue
	}

	plaintext, err := aead.Open(nil, value.Nonce, value.Ciphertext, associatedData)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

func (p *AESGCMProtector) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.key {
		p.key[i] = 0
	}
	p.closed = true
	return nil
}

func (p *AESGCMProtector) newAEAD() (cipher.AEAD, error) {
	block, err := aes.NewCipher(p.key[:])
	if err != nil {
		return nil, ErrInvalidKey
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cannot initialize AES-GCM: %w", err)
	}
	return aead, nil
}

func validateContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("secret protection context is nil")
	}
	return ctx.Err()
}
