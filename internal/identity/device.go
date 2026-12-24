package identity

import (
	"strings"
	"time"
	"unicode/utf8"
)

const MaxDeviceNameLength = 128

type DeviceStatus string

const (
	DeviceStatusPending  DeviceStatus = "PENDING"
	DeviceStatusActive   DeviceStatus = "ACTIVE"
	DeviceStatusRevoked  DeviceStatus = "REVOKED"
	DeviceStatusDisabled DeviceStatus = "DISABLED"
)

type Device struct {
	ClientID  uint32
	Name      string
	Status    DeviceStatus
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

func (d Device) Validate() error {
	if d.ClientID == 0 {
		return ErrInvalidClientID
	}

	name := strings.TrimSpace(d.Name)
	if name == "" || !utf8.ValidString(name) {
		return ErrInvalidDeviceName
	}

	if utf8.RuneCountInString(name) > MaxDeviceNameLength {
		return ErrInvalidDeviceName
	}

	switch d.Status {
	case DeviceStatusPending,
		DeviceStatusActive,
		DeviceStatusRevoked,
		DeviceStatusDisabled:
		return nil
	default:
		return ErrInvalidStatus
	}
}
