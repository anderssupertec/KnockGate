package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DeviceStatusPending  = "PENDING"
	DeviceStatusActive   = "ACTIVE"
	DeviceStatusRevoked  = "REVOKED"
	DeviceStatusDisabled = "DISABLED"

	maxDeviceNameLength = 128
)

var (
	ErrDeviceAlreadyExists = errors.New("device already exists")
	ErrDeviceNotFound      = errors.New("device not found")
	ErrDeviceStateConflict = errors.New("device state conflict")
	ErrInvalidDeviceRecord = errors.New("invalid device record")
)

type DeviceRecord struct {
	ClientID  uint32
	Name      string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

func (s *Store) CreateDevice(ctx context.Context, device DeviceRecord) error {
	if ctx == nil {
		return errors.New("device context is nil")
	}

	if err := validateDeviceRecord(device); err != nil {
		return err
	}

	return s.WithDB(func(db *sql.DB) error {
		result, err := db.ExecContext(ctx, `
			INSERT INTO devices (
				client_id,
				name,
				status,
				created_at,
				updated_at,
				expires_at,
				revoked_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(client_id) DO NOTHING
		`,
			device.ClientID,
			device.Name,
			device.Status,
			device.CreatedAt.UnixMilli(),
			device.UpdatedAt.UnixMilli(),
			timeToUnixMilli(device.ExpiresAt),
			timeToUnixMilli(device.RevokedAt),
		)
		if err != nil {
			return fmt.Errorf("cannot create device: %w", err)
		}

		rowsAffected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("cannot inspect device creation result: %w", err)
		}

		if rowsAffected == 0 {
			return ErrDeviceAlreadyExists
		}

		return nil
	})
}

func (s *Store) GetDevice(ctx context.Context, clientID uint32) (DeviceRecord, error) {
	if ctx == nil {
		return DeviceRecord{}, errors.New("device context is nil")
	}

	if clientID == 0 {
		return DeviceRecord{}, ErrInvalidDeviceRecord
	}

	var device DeviceRecord

	err := s.WithDB(func(db *sql.DB) error {
		var createdAt int64
		var updatedAt int64
		var expiresAt sql.NullInt64
		var revokedAt sql.NullInt64

		err := db.QueryRowContext(ctx, `
			SELECT
				client_id,
				name,
				status,
				created_at,
				updated_at,
				expires_at,
				revoked_at
			FROM devices
			WHERE client_id = ?
		`, clientID).Scan(
			&device.ClientID,
			&device.Name,
			&device.Status,
			&createdAt,
			&updatedAt,
			&expiresAt,
			&revokedAt,
		)

		if errors.Is(err, sql.ErrNoRows) {
			return ErrDeviceNotFound
		}

		if err != nil {
			return fmt.Errorf("cannot read device: %w", err)
		}

		device.CreatedAt = time.UnixMilli(createdAt).UTC()
		device.UpdatedAt = time.UnixMilli(updatedAt).UTC()
		device.ExpiresAt = nullableUnixMilliToTime(expiresAt)
		device.RevokedAt = nullableUnixMilliToTime(revokedAt)

		return nil
	})

	if err != nil {
		return DeviceRecord{}, err
	}

	return device, nil
}

func (s *Store) UpdateDeviceStatus(
	ctx context.Context,
	clientID uint32,
	expectedStatus string,
	newStatus string,
	updatedAt time.Time,
	revokedAt *time.Time,
) error {
	if ctx == nil {
		return errors.New("device context is nil")
	}

	if clientID == 0 ||
		!validDeviceStatus(expectedStatus) ||
		!validDeviceStatus(newStatus) ||
		updatedAt.IsZero() {
		return ErrInvalidDeviceRecord
	}

	if newStatus == DeviceStatusRevoked && revokedAt == nil {
		return ErrInvalidDeviceRecord
	}

	if newStatus != DeviceStatusRevoked && revokedAt != nil {
		return ErrInvalidDeviceRecord
	}

	return s.WithDB(func(db *sql.DB) error {
		result, err := db.ExecContext(ctx, `
			UPDATE devices
			SET
				status = ?,
				updated_at = ?,
				revoked_at = ?
			WHERE client_id = ?
				AND status = ?
		`,
			newStatus,
			updatedAt.UnixMilli(),
			timeToUnixMilli(revokedAt),
			clientID,
			expectedStatus,
		)
		if err != nil {
			return fmt.Errorf("cannot update device status: %w", err)
		}

		rowsAffected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("cannot inspect device update result: %w", err)
		}

		if rowsAffected == 1 {
			return nil
		}

		var exists int

		err = db.QueryRowContext(ctx, `
			SELECT 1 FROM devices WHERE client_id = ?
		`, clientID).Scan(&exists)

		if errors.Is(err, sql.ErrNoRows) {
			return ErrDeviceNotFound
		}

		if err != nil {
			return fmt.Errorf("cannot verify device state: %w", err)
		}

		return ErrDeviceStateConflict
	})
}

func validateDeviceRecord(device DeviceRecord) error {
	if device.ClientID == 0 {
		return ErrInvalidDeviceRecord
	}

	if !utf8.ValidString(device.Name) ||
		strings.TrimSpace(device.Name) == "" ||
		utf8.RuneCountInString(device.Name) > maxDeviceNameLength {
		return ErrInvalidDeviceRecord
	}

	if !validDeviceStatus(device.Status) {
		return ErrInvalidDeviceRecord
	}

	if device.CreatedAt.IsZero() ||
		device.UpdatedAt.IsZero() ||
		device.UpdatedAt.Before(device.CreatedAt) {
		return ErrInvalidDeviceRecord
	}

	if device.Status == DeviceStatusRevoked && device.RevokedAt == nil {
		return ErrInvalidDeviceRecord
	}

	if device.Status != DeviceStatusRevoked && device.RevokedAt != nil {
		return ErrInvalidDeviceRecord
	}

	return nil
}

func validDeviceStatus(status string) bool {
	switch status {
	case DeviceStatusPending,
		DeviceStatusActive,
		DeviceStatusRevoked,
		DeviceStatusDisabled:
		return true
	default:
		return false
	}
}

func timeToUnixMilli(value *time.Time) any {
	if value == nil {
		return nil
	}

	return value.UTC().UnixMilli()
}

func nullableUnixMilliToTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}

	result := time.UnixMilli(value.Int64).UTC()
	return &result
}
