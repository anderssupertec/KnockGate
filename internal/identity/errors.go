package identity

import "errors"

var (
	ErrInvalidClientID                = errors.New("invalid client ID")
	ErrInvalidDeviceName              = errors.New("invalid device name")
	ErrInvalidStatus                  = errors.New("invalid device status")
	ErrClientIDCollision              = errors.New("client ID collision")
	ErrDeviceNotFound                 = errors.New("device not found")
	ErrDeviceNotActive                = errors.New("device is not active")
	ErrInvalidStateTransition         = errors.New("invalid device state transition")
	ErrInvalidContext                 = errors.New("context is nil")
	ErrRepositoryUnavailable          = errors.New("device repository is unavailable")
	ErrCredentialProtectorUnavailable = errors.New("credential protector is unavailable")
	ErrCredentialUnavailable          = errors.New("device credential is unavailable")
	ErrProvisioningFailed             = errors.New("device provisioning failed")
)
