package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/anderssupertec/KnockGate/internal/identity"
)

func TestIdentityManagerWithSQLiteRepository(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}
	defer store.Close()

	repository := NewIdentityRepository(store)
	manager := identity.NewManager(repository)
	ctx := context.Background()

	device, err := manager.RegisterDevice(ctx, "Test Laptop")
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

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
