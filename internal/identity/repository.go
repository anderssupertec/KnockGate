package identity

import (
	"context"
	"time"
)

type DeviceRepository interface {
	CreateDevice(ctx context.Context, device Device) error

	GetDevice(ctx context.Context, clientID uint32) (Device, error)

	UpdateDeviceStatus(
		ctx context.Context,
		clientID uint32,
		expectedStatus DeviceStatus,
		newStatus DeviceStatus,
		updatedAt time.Time,
		revokedAt *time.Time,
	) error
}
