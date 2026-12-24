package identity

import (
	"errors"
	"strings"
	"testing"
)

func validTestDevice() Device {
	return Device{
		ClientID: 123456789,
		Name:     "Test Device",
		Status:   DeviceStatusPending,
	}
}

func TestDeviceValidateAcceptsValidDevice(t *testing.T) {
	device := validTestDevice()

	if err := device.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDeviceValidateRejectsZeroClientID(t *testing.T) {
	device := validTestDevice()
	device.ClientID = 0

	if err := device.Validate(); !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("Validate() error = %v, want ErrInvalidClientID", err)
	}
}

func TestDeviceValidateRejectsInvalidName(t *testing.T) {
	tests := []struct {
		name       string
		deviceName string
	}{
		{
			name:       "empty",
			deviceName: "",
		},
		{
			name:       "whitespace",
			deviceName: "   ",
		},
		{
			name:       "too long",
			deviceName: strings.Repeat("a", MaxDeviceNameLength+1),
		},
		{
			name:       "invalid UTF-8",
			deviceName: string([]byte{0xff, 0xfe}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			device := validTestDevice()
			device.Name = test.deviceName

			if err := device.Validate(); !errors.Is(err, ErrInvalidDeviceName) {
				t.Fatalf(
					"Validate() error = %v, want ErrInvalidDeviceName",
					err,
				)
			}
		})
	}
}

func TestDeviceValidateAcceptsMaximumNameLength(t *testing.T) {
	device := validTestDevice()
	device.Name = strings.Repeat("a", MaxDeviceNameLength)

	if err := device.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDeviceValidateRejectsInvalidStatus(t *testing.T) {
	device := validTestDevice()
	device.Status = "UNKNOWN"

	if err := device.Validate(); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("Validate() error = %v, want ErrInvalidStatus", err)
	}
}

func TestDeviceValidateAcceptsAllSupportedStatuses(t *testing.T) {
	statuses := []DeviceStatus{
		DeviceStatusPending,
		DeviceStatusActive,
		DeviceStatusRevoked,
		DeviceStatusDisabled,
	}

	for _, status := range statuses {
		t.Run(string(status), func(t *testing.T) {
			device := validTestDevice()
			device.Status = status

			if err := device.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}
