package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/anderssupertec/KnockGate/internal/identity"
	"github.com/anderssupertec/KnockGate/internal/securestore"
)

func TestIdentityManagerWithSQLiteRepository(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}
	defer store.Close()

	repository := NewIdentityRepository(store)
	protector, err := securestore.NewAESGCMProtector(make([]byte, securestore.AES256KeySize))
	if err != nil {
		t.Fatalf("NewAESGCMProtector() error = %v", err)
	}
	manager := identity.NewManager(repository, protector)
	ctx := context.Background()

	bundle, err := manager.RegisterDevice(ctx, "Test Laptop")
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	device := bundle.Device
	if device.Status != identity.DeviceStatusPending {
		t.Fatalf("initial status = %q, want PENDING", device.Status)
	}

	if err := manager.ActivateDevice(ctx, device.ClientID); err != nil {
		t.Fatalf("ActivateDevice() error = %v", err)
	}

	stored, err := manager.GetDevice(ctx, device.ClientID)
	if err != nil {
		t.Fatalf("GetDevice() error = %v", err)
	}

	if stored.Status != identity.DeviceStatusActive {
		t.Fatalf("stored status = %q, want ACTIVE", stored.Status)
	}

	if err := manager.DisableDevice(ctx, device.ClientID); err != nil {
		t.Fatalf("DisableDevice() error = %v", err)
	}

	if err := manager.ActivateDevice(ctx, device.ClientID); !errors.Is(
		err,
		identity.ErrInvalidStateTransition,
	) {
		t.Fatalf(
			"ActivateDevice() error = %v, want ErrInvalidStateTransition",
			err,
		)
	}

	if err := manager.RevokeDevice(ctx, device.ClientID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}

	stored, err = manager.GetDevice(ctx, device.ClientID)
	if err != nil {
		t.Fatalf("GetDevice() after revocation error = %v", err)
	}

	if stored.Status != identity.DeviceStatusRevoked {
		t.Fatalf("final status = %q, want REVOKED", stored.Status)
	}

	if stored.RevokedAt == nil {
		t.Fatal("RevokedAt was not persisted")
	}

	if err := manager.ActivateDevice(ctx, device.ClientID); !errors.Is(
		err,
		identity.ErrInvalidStateTransition,
	) {
		t.Fatalf(
			"activation after revocation error = %v, want ErrInvalidStateTransition",
			err,
		)
	}
}

func TestIdentityRepositoryPersistsOnlyEncryptedKnockKey(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	protector, err := securestore.NewAESGCMProtector(bytes.Repeat([]byte{0x31}, securestore.AES256KeySize))
	if err != nil {
		t.Fatal(err)
	}
	manager := identity.NewManager(NewIdentityRepository(store), protector)
	bundle, err := manager.RegisterDevice(context.Background(), "Encrypted Device")
	if err != nil {
		t.Fatal(err)
	}

	var plaintextMatches int
	err = store.WithDB(func(db *sql.DB) error {
		return db.QueryRow(`SELECT count(*) FROM device_credentials WHERE ciphertext = ?`, bundle.KnockKey[:]).Scan(&plaintextMatches)
	})
	if err != nil {
		t.Fatal(err)
	}
	if plaintextMatches != 0 {
		t.Fatal("plaintext KnockKey was persisted")
	}

	if err := manager.ActivateDevice(context.Background(), bundle.Device.ClientID); err != nil {
		t.Fatal(err)
	}
	if err := manager.WithKnockKey(context.Background(), bundle.Device.ClientID, func(key []byte) error {
		if !bytes.Equal(key, bundle.KnockKey[:]) {
			t.Fatal("persisted KnockKey does not match provisioning value")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithKnockKey() error = %v", err)
	}

	if err := manager.RevokeDevice(context.Background(), bundle.Device.ClientID); err != nil {
		t.Fatal(err)
	}
	var credentialCount int
	err = store.WithDB(func(db *sql.DB) error {
		return db.QueryRow(`SELECT count(*) FROM device_credentials WHERE client_id = ?`, bundle.Device.ClientID).Scan(&credentialCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	if credentialCount != 0 {
		t.Fatal("revoked device credential was not deleted")
	}
}
