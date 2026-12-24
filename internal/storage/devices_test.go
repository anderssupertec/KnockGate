package storage

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openDeviceTestStore(t *testing.T) *Store {
	t.Helper()

	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	return store
}

func validTestDeviceRecord() DeviceRecord {
	now := time.Now().UTC().Truncate(time.Millisecond)

	return DeviceRecord{
		ClientID:  123456789,
		Name:      "Test Device",
		Status:    DeviceStatusPending,
		CreatedAt: now,
		UpdatedAt: now,
	}
}

func TestCreateAndGetDevice(t *testing.T) {
	store := openDeviceTestStore(t)
	ctx := context.Background()

	expected := validTestDeviceRecord()

	expiresAt := expected.CreatedAt.Add(24 * time.Hour)
	expected.ExpiresAt = &expiresAt

	if err := store.CreateDevice(ctx, expected); err != nil {
		t.Fatalf("CreateDevice() error = %v", err)
	}

	actual, err := store.GetDevice(ctx, expected.ClientID)
	if err != nil {
		t.Fatalf("GetDevice() error = %v", err)
	}

	if actual.ClientID != expected.ClientID {
		t.Fatalf("ClientID = %d, want %d", actual.ClientID, expected.ClientID)
	}

	if actual.Name != expected.Name {
		t.Fatalf("Name = %q, want %q", actual.Name, expected.Name)
	}

	if actual.Status != expected.Status {
		t.Fatalf("Status = %q, want %q", actual.Status, expected.Status)
	}

	if !actual.CreatedAt.Equal(expected.CreatedAt) {
		t.Fatalf("CreatedAt = %v, want %v", actual.CreatedAt, expected.CreatedAt)
	}

	if !actual.UpdatedAt.Equal(expected.UpdatedAt) {
		t.Fatalf("UpdatedAt = %v, want %v", actual.UpdatedAt, expected.UpdatedAt)
	}

	if actual.ExpiresAt == nil || !actual.ExpiresAt.Equal(expiresAt) {
		t.Fatal("ExpiresAt was not preserved")
	}

	if actual.RevokedAt != nil {
		t.Fatal("RevokedAt should be nil")
	}
}

func TestCreateDeviceRejectsDuplicateClientID(t *testing.T) {
	store := openDeviceTestStore(t)
	ctx := context.Background()

	device := validTestDeviceRecord()

	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("first CreateDevice() error = %v", err)
	}

	err := store.CreateDevice(ctx, device)
	if !errors.Is(err, ErrDeviceAlreadyExists) {
		t.Fatalf("second CreateDevice() error = %v, want ErrDeviceAlreadyExists", err)
	}
}

func TestCreateDeviceRejectsInvalidRecord(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*DeviceRecord)
	}{
		{
			name: "zero client ID",
			mutate: func(device *DeviceRecord) {
				device.ClientID = 0
			},
		},
		{
			name: "empty name",
			mutate: func(device *DeviceRecord) {
				device.Name = ""
			},
		},
		{
			name: "invalid status",
			mutate: func(device *DeviceRecord) {
				device.Status = "UNKNOWN"
			},
		},
		{
			name: "zero creation time",
			mutate: func(device *DeviceRecord) {
				device.CreatedAt = time.Time{}
			},
		},
		{
			name: "revoked without timestamp",
			mutate: func(device *DeviceRecord) {
				device.Status = DeviceStatusRevoked
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := openDeviceTestStore(t)
			device := validTestDeviceRecord()

			test.mutate(&device)

			err := store.CreateDevice(context.Background(), device)
			if !errors.Is(err, ErrInvalidDeviceRecord) {
				t.Fatalf("CreateDevice() error = %v, want ErrInvalidDeviceRecord", err)
			}
		})
	}
}

func TestGetDeviceRejectsUnknownClientID(t *testing.T) {
	store := openDeviceTestStore(t)

	_, err := store.GetDevice(context.Background(), 987654321)
	if !errors.Is(err, ErrDeviceNotFound) {
		t.Fatalf("GetDevice() error = %v, want ErrDeviceNotFound", err)
	}
}

func TestUpdateDeviceStatus(t *testing.T) {
	store := openDeviceTestStore(t)
	ctx := context.Background()

	device := validTestDeviceRecord()

	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("CreateDevice() error = %v", err)
	}

	updatedAt := device.CreatedAt.Add(time.Minute)

	err := store.UpdateDeviceStatus(
		ctx,
		device.ClientID,
		DeviceStatusPending,
		DeviceStatusActive,
		updatedAt,
		nil,
	)
	if err != nil {
		t.Fatalf("UpdateDeviceStatus() error = %v", err)
	}

	actual, err := store.GetDevice(ctx, device.ClientID)
	if err != nil {
		t.Fatalf("GetDevice() error = %v", err)
	}

	if actual.Status != DeviceStatusActive {
		t.Fatalf("Status = %q, want ACTIVE", actual.Status)
	}

	if !actual.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("UpdatedAt = %v, want %v", actual.UpdatedAt, updatedAt)
	}

	err = store.UpdateDeviceStatus(
		ctx,
		device.ClientID,
		DeviceStatusPending,
		DeviceStatusActive,
		updatedAt.Add(time.Minute),
		nil,
	)
	if !errors.Is(err, ErrDeviceStateConflict) {
		t.Fatalf("second UpdateDeviceStatus() error = %v, want ErrDeviceStateConflict", err)
	}
}

func TestRevokeDeviceRequiresRevocationTimestamp(t *testing.T) {
	store := openDeviceTestStore(t)
	ctx := context.Background()

	device := validTestDeviceRecord()

	if err := store.CreateDevice(ctx, device); err != nil {
		t.Fatalf("CreateDevice() error = %v", err)
	}

	err := store.UpdateDeviceStatus(
		ctx,
		device.ClientID,
		DeviceStatusPending,
		DeviceStatusRevoked,
		device.CreatedAt.Add(time.Minute),
		nil,
	)

	if !errors.Is(err, ErrInvalidDeviceRecord) {
		t.Fatalf("UpdateDeviceStatus() error = %v, want ErrInvalidDeviceRecord", err)
	}
}

func TestConcurrentDeviceCreationAllowsOnlyOneRecord(t *testing.T) {
	store := openDeviceTestStore(t)
	ctx := context.Background()

	const workers = 16

	device := validTestDeviceRecord()

	var waitGroup sync.WaitGroup
	var successful atomic.Int32
	var duplicates atomic.Int32

	for i := 0; i < workers; i++ {
		waitGroup.Add(1)

		go func() {
			defer waitGroup.Done()

			err := store.CreateDevice(ctx, device)

			switch {
			case err == nil:
				successful.Add(1)
			case errors.Is(err, ErrDeviceAlreadyExists):
				duplicates.Add(1)
			default:
				t.Errorf("CreateDevice() unexpected error = %v", err)
			}
		}()
	}

	waitGroup.Wait()

	if successful.Load() != 1 {
		t.Fatalf("successful creations = %d, want 1", successful.Load())
	}

	if duplicates.Load() != workers-1 {
		t.Fatalf("duplicate results = %d, want %d", duplicates.Load(), workers-1)
	}
}
