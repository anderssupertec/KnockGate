package identity

import (
	"context"
	"errors"
	"strings"
	"time"
)

const maxClientIDGenerationAttempts = 10

type Manager struct {
	repository     DeviceRepository
	generateClient func() (uint32, error)
}

func NewManager(repository DeviceRepository) *Manager {
	return &Manager{
		repository:     repository,
		generateClient: GenerateClientID,
	}
}

func (m *Manager) RegisterDevice(
	ctx context.Context,
	name string,
) (Device, error) {
	if err := m.validate(ctx); err != nil {
		return Device{}, err
	}

	name = strings.TrimSpace(name)

	if name == "" {
		return Device{}, ErrInvalidDeviceName
	}

	now := time.Now().UTC()

	for attempt := 0; attempt < maxClientIDGenerationAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Device{}, err
		}

		clientID, err := m.generateClient()
		if err != nil {
			return Device{}, err
		}

		device := Device{
			ClientID:  clientID,
			Name:      name,
			Status:    DeviceStatusPending,
			CreatedAt: now,
			UpdatedAt: now,
		}

		if err := device.Validate(); err != nil {
			return Device{}, err
		}

		err = m.repository.CreateDevice(ctx, device)
		if errors.Is(err, ErrClientIDCollision) {
			continue
		}

		if err != nil {
			return Device{}, err
		}

		return device, nil
	}

	return Device{}, ErrClientIDCollision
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

func (m *Manager) ActivateDevice(
	ctx context.Context,
	clientID uint32,
) error {
	return m.transition(
		ctx,
		clientID,
		DeviceStatusPending,
		DeviceStatusActive,
	)
}

func (m *Manager) DisableDevice(
	ctx context.Context,
	clientID uint32,
) error {
	return m.transition(
		ctx,
		clientID,
		DeviceStatusActive,
		DeviceStatusDisabled,
	)
}

func (m *Manager) RevokeDevice(
	ctx context.Context,
	clientID uint32,
) error {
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
	case DeviceStatusPending,
		DeviceStatusActive,
		DeviceStatusDisabled:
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

	now := time.Now().UTC()

	return m.repository.UpdateDeviceStatus(
		ctx,
		clientID,
		expectedStatus,
		newStatus,
		now,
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
