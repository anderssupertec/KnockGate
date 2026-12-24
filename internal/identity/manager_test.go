package identity

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type testDeviceRepository struct {
	mu      sync.Mutex
	devices map[uint32]Device
}

func newTestDeviceRepository() *testDeviceRepository {
	return &testDeviceRepository{
		devices: make(map[uint32]Device),
	}
}

func (r *testDeviceRepository) CreateDevice(
	ctx context.Context,
	device Device,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.devices[device.ClientID]; exists {
		return ErrClientIDCollision
	}

	r.devices[device.ClientID] = device
	return nil
}

func (r *testDeviceRepository) GetDevice(
	ctx context.Context,
	clientID uint32,
) (Device, error) {
	if err := ctx.Err(); err != nil {
		return Device{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	device, exists := r.devices[clientID]
	if !exists {
		return Device{}, ErrDeviceNotFound
	}

	return device, nil
}

func (r *testDeviceRepository) UpdateDeviceStatus(
	ctx context.Context,
	clientID uint32,
	expectedStatus DeviceStatus,
	newStatus DeviceStatus,
	updatedAt time.Time,
	revokedAt *time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	device, exists := r.devices[clientID]
	if !exists {
		return ErrDeviceNotFound
	}

	if device.Status != expectedStatus {
		return ErrInvalidStateTransition
	}

	device.Status = newStatus
	device.UpdatedAt = updatedAt
	device.RevokedAt = revokedAt

	r.devices[clientID] = device
	return nil
}

func TestRegisterDevice(t *testing.T) {
	repository := newTestDeviceRepository()
	manager := NewManager(repository)

	device, err := manager.RegisterDevice(
		context.Background(),
		"  Test Laptop  ",
	)
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	if device.ClientID == 0 {
		t.Fatal("RegisterDevice() returned zero ClientID")
	}

	if device.Name != "Test Laptop" {
		t.Fatalf("Name = %q, want Test Laptop", device.Name)
	}

	if device.Status != DeviceStatusPending {
		t.Fatalf("Status = %q, want PENDING", device.Status)
	}

	if device.CreatedAt.IsZero() || device.UpdatedAt.IsZero() {
		t.Fatal("registration timestamps were not initialized")
	}

	stored, err := manager.GetDevice(
		context.Background(),
		device.ClientID,
	)
	if err != nil {
		t.Fatalf("GetDevice() error = %v", err)
	}

	if stored.ClientID != device.ClientID {
		t.Fatalf("stored ClientID = %d, want %d", stored.ClientID, device.ClientID)
	}
}

func TestRegisterDeviceRetriesClientIDCollision(t *testing.T) {
	repository := newTestDeviceRepository()

	existing := Device{
		ClientID:  100,
		Name:      "Existing Device",
		Status:    DeviceStatusPending,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	if err := repository.CreateDevice(context.Background(), existing); err != nil {
		t.Fatalf("cannot create existing device: %v", err)
	}

	manager := NewManager(repository)

	ids := []uint32{100, 200}
	generationCalls := 0

	manager.generateClient = func() (uint32, error) {
		if generationCalls >= len(ids) {
			return 0, errors.New("unexpected ID generation call")
		}

		id := ids[generationCalls]
		generationCalls++

		return id, nil
	}

	device, err := manager.RegisterDevice(
		context.Background(),
		"New Device",
	)
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	if device.ClientID != 200 {
		t.Fatalf("ClientID = %d, want 200", device.ClientID)
	}

	if generationCalls != 2 {
		t.Fatalf("generation calls = %d, want 2", generationCalls)
	}
}

func TestRegisterDeviceRejectsEmptyName(t *testing.T) {
	manager := NewManager(newTestDeviceRepository())

	_, err := manager.RegisterDevice(context.Background(), "   ")
	if !errors.Is(err, ErrInvalidDeviceName) {
		t.Fatalf("RegisterDevice() error = %v, want ErrInvalidDeviceName", err)
	}
}

func TestRegisterDeviceStopsAfterCollisionLimit(t *testing.T) {
	repository := newTestDeviceRepository()

	existing := Device{
		ClientID:  100,
		Name:      "Existing Device",
		Status:    DeviceStatusPending,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	if err := repository.CreateDevice(context.Background(), existing); err != nil {
		t.Fatalf("cannot create existing device: %v", err)
	}

	manager := NewManager(repository)

	generationCalls := 0
	manager.generateClient = func() (uint32, error) {
		generationCalls++
		return 100, nil
	}

	_, err := manager.RegisterDevice(
		context.Background(),
		"New Device",
	)

	if !errors.Is(err, ErrClientIDCollision) {
		t.Fatalf("RegisterDevice() error = %v, want ErrClientIDCollision", err)
	}

	if generationCalls != maxClientIDGenerationAttempts {
		t.Fatalf(
			"generation calls = %d, want %d",
			generationCalls,
			maxClientIDGenerationAttempts,
		)
	}
}

func TestDeviceStateTransitions(t *testing.T) {
	tests := []struct {
		name       string
		prepare    func(*Manager, uint32) error
		operation  func(*Manager, uint32) error
		wantStatus DeviceStatus
	}{
		{
			name: "activate pending device",
			operation: func(m *Manager, id uint32) error {
				return m.ActivateDevice(context.Background(), id)
			},
			wantStatus: DeviceStatusActive,
		},
		{
			name: "disable active device",
			prepare: func(m *Manager, id uint32) error {
				return m.ActivateDevice(context.Background(), id)
			},
			operation: func(m *Manager, id uint32) error {
				return m.DisableDevice(context.Background(), id)
			},
			wantStatus: DeviceStatusDisabled,
		},
		{
			name: "revoke pending device",
			operation: func(m *Manager, id uint32) error {
				return m.RevokeDevice(context.Background(), id)
			},
			wantStatus: DeviceStatusRevoked,
		},
		{
			name: "revoke active device",
			prepare: func(m *Manager, id uint32) error {
				return m.ActivateDevice(context.Background(), id)
			},
			operation: func(m *Manager, id uint32) error {
				return m.RevokeDevice(context.Background(), id)
			},
			wantStatus: DeviceStatusRevoked,
		},
		{
			name: "revoke disabled device",
			prepare: func(m *Manager, id uint32) error {
				if err := m.ActivateDevice(context.Background(), id); err != nil {
					return err
				}
				return m.DisableDevice(context.Background(), id)
			},
			operation: func(m *Manager, id uint32) error {
				return m.RevokeDevice(context.Background(), id)
			},
			wantStatus: DeviceStatusRevoked,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := newTestDeviceRepository()
			manager := NewManager(repository)

			device, err := manager.RegisterDevice(
				context.Background(),
				"Test Device",
			)
			if err != nil {
				t.Fatalf("RegisterDevice() error = %v", err)
			}

			if test.prepare != nil {
				if err := test.prepare(manager, device.ClientID); err != nil {
					t.Fatalf("prepare() error = %v", err)
				}
			}

			if err := test.operation(manager, device.ClientID); err != nil {
				t.Fatalf("operation() error = %v", err)
			}

			actual, err := manager.GetDevice(
				context.Background(),
				device.ClientID,
			)
			if err != nil {
				t.Fatalf("GetDevice() error = %v", err)
			}

			if actual.Status != test.wantStatus {
				t.Fatalf(
					"Status = %q, want %q",
					actual.Status,
					test.wantStatus,
				)
			}

			if test.wantStatus == DeviceStatusRevoked && actual.RevokedAt == nil {
				t.Fatal("RevokedAt was not set")
			}
		})
	}
}

func TestRevokedDeviceCannotBeReactivated(t *testing.T) {
	repository := newTestDeviceRepository()
	manager := NewManager(repository)

	device, err := manager.RegisterDevice(
		context.Background(),
		"Test Device",
	)
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	if err := manager.RevokeDevice(context.Background(), device.ClientID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}

	err = manager.ActivateDevice(context.Background(), device.ClientID)
	if !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("ActivateDevice() error = %v, want ErrInvalidStateTransition", err)
	}

	err = manager.RevokeDevice(context.Background(), device.ClientID)
	if !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("second RevokeDevice() error = %v, want ErrInvalidStateTransition", err)
	}
}

func TestDisabledDeviceCannotBeActivated(t *testing.T) {
	repository := newTestDeviceRepository()
	manager := NewManager(repository)

	device, err := manager.RegisterDevice(
		context.Background(),
		"Test Device",
	)
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	if err := manager.ActivateDevice(context.Background(), device.ClientID); err != nil {
		t.Fatalf("ActivateDevice() error = %v", err)
	}

	if err := manager.DisableDevice(context.Background(), device.ClientID); err != nil {
		t.Fatalf("DisableDevice() error = %v", err)
	}

	err = manager.ActivateDevice(context.Background(), device.ClientID)
	if !errors.Is(err, ErrInvalidStateTransition) {
		t.Fatalf("ActivateDevice() error = %v, want ErrInvalidStateTransition", err)
	}
}

func TestConcurrentActivationAllowsOnlyOneTransition(t *testing.T) {
	repository := newTestDeviceRepository()
	manager := NewManager(repository)

	device, err := manager.RegisterDevice(
		context.Background(),
		"Test Device",
	)
	if err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}

	const workers = 16

	var waitGroup sync.WaitGroup
	var successes int
	var conflicts int
	var resultMu sync.Mutex

	for i := 0; i < workers; i++ {
		waitGroup.Add(1)

		go func() {
			defer waitGroup.Done()

			err := manager.ActivateDevice(
				context.Background(),
				device.ClientID,
			)

			resultMu.Lock()
			defer resultMu.Unlock()

			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrInvalidStateTransition):
				conflicts++
			default:
				t.Errorf("ActivateDevice() unexpected error = %v", err)
			}
		}()
	}

	waitGroup.Wait()

	if successes != 1 {
		t.Fatalf("successful transitions = %d, want 1", successes)
	}

	if conflicts != workers-1 {
		t.Fatalf("conflicts = %d, want %d", conflicts, workers-1)
	}
}

func TestManagerRejectsNilContext(t *testing.T) {
	manager := NewManager(newTestDeviceRepository())

	_, err := manager.RegisterDevice(nil, "Test Device")
	if !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("RegisterDevice() error = %v, want ErrInvalidContext", err)
	}
}

func TestManagerRejectsNilRepository(t *testing.T) {
	manager := NewManager(nil)

	_, err := manager.RegisterDevice(context.Background(), "Test Device")
	if !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatalf("RegisterDevice() error = %v, want ErrRepositoryUnavailable", err)
	}
}
