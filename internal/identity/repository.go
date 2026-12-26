package identity

import (
	"context"
	"time"

	"github.com/anderssupertec/KnockGate/internal/securestore"
)

type DeviceRepository interface {
	CreateDeviceWithCredential(
		ctx context.Context,
		device Device,
		credential securestore.EncryptedValue,
	) error

	GetDevice(ctx context.Context, clientID uint32) (Device, error)

	GetDeviceCredential(
		ctx context.Context,
		clientID uint32,
	) (securestore.EncryptedValue, error)

	UpdateDeviceStatus(
		ctx context.Context,
		clientID uint32,
		expectedStatus DeviceStatus,
		newStatus DeviceStatus,
		updatedAt time.Time,
		revokedAt *time.Time,
	) error
}
