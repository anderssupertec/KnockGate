package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/anderssupertec/KnockGate/internal/securestore"
)

const maxClientIDGenerationAttempts = 10

const knockKeyAADPrefix = "knockgate/device-credential/v1/client-id/"

type ProvisioningBundle struct {
	Device   Device
	KnockKey [KnockKeySize]byte
}

type Manager struct {
	repository     DeviceRepository
	protector      securestore.Protector
	generateClient func() (uint32, error)
	generateKey    func() ([KnockKeySize]byte, error)
}

func NewManager(
	repository DeviceRepository,
	protector securestore.Protector,
) *Manager {
	return &Manager{
		repository:     repository,
		protector:      protector,
		generateClient: GenerateClientID,
		generateKey:    GenerateKnockKey,
	}
}

// RegisterDevice creates the device and its encrypted KnockKey atomically.
// The returned KnockKey is the only plaintext copy intended for initial
// provisioning; callers must not log or persist it outside the provisioning flow.
func (m *Manager) RegisterDevice(
	ctx context.Context,
	name string,
) (ProvisioningBundle, error) {
	if err := m.validate(ctx); err != nil {
		return ProvisioningBundle{}, err
	}
	if m.protector == nil {
		return ProvisioningBundle{}, ErrCredentialProtectorUnavailable
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return ProvisioningBundle{}, ErrInvalidDeviceName
	}

	now := time.Now().UTC()

	for attempt := 0; attempt < maxClientIDGenerationAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return ProvisioningBundle{}, err
		}

		clientID, err := m.generateClient()
		if err != nil {
			return ProvisioningBundle{}, err
		}
		knockKey, err := m.generateKey()
		if err != nil {
			return ProvisioningBundle{}, err
		}

		device := Device{
			ClientID:  clientID,
			Name:      name,
			Status:    DeviceStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := device.Validate(); err != nil {
			zeroKnockKey(&knockKey)
			return ProvisioningBundle{}, err
		}

		credential, err := m.protector.Protect(
			ctx,
			knockKey[:],
			knockKeyAssociatedData(clientID),
		)
		if err != nil {
			zeroKnockKey(&knockKey)
			return ProvisioningBundle{}, fmt.Errorf("%w: cannot protect KnockKey: %v", ErrProvisioningFailed, err)
		}

		err = m.repository.CreateDeviceWithCredential(ctx, device, credential)
		if errors.Is(err, ErrClientIDCollision) {
			zeroKnockKey(&knockKey)
			continue
		}
		if err != nil {
			zeroKnockKey(&knockKey)
			return ProvisioningBundle{}, err
		}

		return ProvisioningBundle{Device: device, KnockKey: knockKey}, nil
	}

	return ProvisioningBundle{}, ErrClientIDCollision
}

// WithKnockKey provides a short-lived plaintext key to an internal consumer.
// The callback must not retain the supplied byte slice after it returns.
func (m *Manager) WithKnockKey(
	ctx context.Context,
	clientID uint32,
	consumer func([]byte) error,
) error {
	if err := m.validate(ctx); err != nil {
		return err
	}
	if clientID == 0 {
		return ErrInvalidClientID
	}
	if consumer == nil {
		return ErrCredentialUnavailable
	}
	if m.protector == nil {
		return ErrCredentialProtectorUnavailable
	}

	device, err := m.repository.GetDevice(ctx, clientID)
	if err != nil {
		return err
	}
	if device.Status != DeviceStatusActive {
		return ErrDeviceNotActive
	}

	credential, err := m.repository.GetDeviceCredential(ctx, clientID)
	if err != nil {
		return err
	}

	plaintext, err := m.protector.Unprotect(
		ctx,
		credential,
		knockKeyAssociatedData(clientID),
	)
	if err != nil {
		return fmt.Errorf("cannot unprotect device KnockKey: %w", err)
	}
	defer zeroBytes(plaintext)

	if len(plaintext) != KnockKeySize {
		return ErrCredentialUnavailable
	}

	return consumer(plaintext)
}

func (m *Manager) GetDevice(
	ctx context.Context,
	clientID uint32,
) (Device, error) {
	if err := m.validate(ctx); err != nil {
		return Device{}, err
	}
	if clientID == 0 {
		return Device{}, ErrInvalidClientID
	}
	return m.repository.GetDevice(ctx, clientID)
}

func (m *Manager) ActivateDevice(ctx context.Context, clientID uint32) error {
	return m.transition(ctx, clientID, DeviceStatusPending, DeviceStatusActive)
}

func (m *Manager) DisableDevice(ctx context.Context, clientID uint32) error {
	return m.transition(ctx, clientID, DeviceStatusActive, DeviceStatusDisabled)
}

func (m *Manager) RevokeDevice(ctx context.Context, clientID uint32) error {
	if err := m.validate(ctx); err != nil {
		return err
	}
	if clientID == 0 {
		return ErrInvalidClientID
	}

	device, err := m.repository.GetDevice(ctx, clientID)
	if err != nil {
		return err
	}

	switch device.Status {
	case DeviceStatusPending, DeviceStatusActive, DeviceStatusDisabled:
		now := time.Now().UTC()
		return m.repository.UpdateDeviceStatus(
			ctx,
			clientID,
			device.Status,
			DeviceStatusRevoked,
			now,
			&now,
		)
	default:
		return ErrInvalidStateTransition
	}
}

func (m *Manager) transition(
	ctx context.Context,
	clientID uint32,
	expectedStatus DeviceStatus,
	newStatus DeviceStatus,
) error {
	if err := m.validate(ctx); err != nil {
		return err
	}
	if clientID == 0 {
		return ErrInvalidClientID
	}
	return m.repository.UpdateDeviceStatus(
		ctx,
		clientID,
		expectedStatus,
		newStatus,
		time.Now().UTC(),
		nil,
	)
}

func (m *Manager) validate(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidContext
	}
	if m == nil || m.repository == nil {
		return ErrRepositoryUnavailable
	}
	return ctx.Err()
}

func knockKeyAssociatedData(clientID uint32) []byte {
	return []byte(knockKeyAADPrefix + fmt.Sprint(clientID))
}

func zeroKnockKey(key *[KnockKeySize]byte) {
	if key == nil {
		return
	}
	for i := range key {
		key[i] = 0
	}
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
