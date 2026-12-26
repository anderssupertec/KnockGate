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

type DeviceCredentialRecord struct {
	ClientID   uint32
	Version    uint32
	Nonce      []byte
	Ciphertext []byte
	CreatedAt  time.Time
}

func (s *Store) CreateDeviceWithCredential(
	ctx context.Context,
	device DeviceRecord,
	credential DeviceCredentialRecord,
) error {
	if ctx == nil {
		return errors.New("device context is nil")
	}
	if err := validateDeviceRecord(device); err != nil {
		return err
	}
	if credential.ClientID != device.ClientID ||
		credential.Version == 0 ||
		len(credential.Nonce) != 12 ||
		len(credential.Ciphertext) < 48 ||
		credential.CreatedAt.IsZero() {
		return ErrInvalidDeviceRecord
	}

	return s.WithDB(func(db *sql.DB) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("cannot begin device registration: %w", err)
		}
		defer tx.Rollback()

		result, err := tx.ExecContext(ctx, `
			INSERT INTO devices (
				client_id, name, status, created_at, updated_at, expires_at, revoked_at
			) VALUES (?, ?, ?, ?, ?, ?, ?)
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

		_, err = tx.ExecContext(ctx, `
			INSERT INTO device_credentials (
				client_id, format_version, nonce, ciphertext, created_at
			) VALUES (?, ?, ?, ?, ?)
		`, credential.ClientID, credential.Version, credential.Nonce,
			credential.Ciphertext, credential.CreatedAt.UTC().UnixMilli())
		if err != nil {
			return fmt.Errorf("cannot save encrypted device credential: %w", err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("cannot commit device registration: %w", err)
		}
		return nil
	})
}

func (s *Store) GetDeviceCredential(
	ctx context.Context,
	clientID uint32,
) (DeviceCredentialRecord, error) {
	if ctx == nil {
		return DeviceCredentialRecord{}, errors.New("credential context is nil")
	}
	if clientID == 0 {
		return DeviceCredentialRecord{}, ErrInvalidDeviceRecord
	}

	var credential DeviceCredentialRecord
	var createdAt int64
	err := s.WithDB(func(db *sql.DB) error {
		err := db.QueryRowContext(ctx, `
			SELECT c.client_id, c.format_version, c.nonce, c.ciphertext, c.created_at
			FROM device_credentials AS c
			INNER JOIN devices AS d ON d.client_id = c.client_id
			WHERE c.client_id = ? AND d.status = 'ACTIVE'
		`, clientID).Scan(
			&credential.ClientID,
			&credential.Version,
			&credential.Nonce,
			&credential.Ciphertext,
			&createdAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDeviceNotFound
		}
		if err != nil {
			return fmt.Errorf("cannot read encrypted device credential: %w", err)
		}
		credential.CreatedAt = time.UnixMilli(createdAt).UTC()
		return nil
	})
	if err != nil {
		return DeviceCredentialRecord{}, err
	}
	return credential, nil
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
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("cannot begin device status update: %w", err)
		}
		defer tx.Rollback()

		result, err := tx.ExecContext(ctx, `
			UPDATE devices
			SET status = ?, updated_at = ?, revoked_at = ?
			WHERE client_id = ? AND status = ?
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
			if newStatus == DeviceStatusRevoked {
				if _, err := tx.ExecContext(ctx, `DELETE FROM device_credentials WHERE client_id = ?`, clientID); err != nil {
					return fmt.Errorf("cannot delete revoked device credential: %w", err)
				}
			}
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("cannot commit device status update: %w", err)
			}
			return nil
		}

		var exists int

		err = tx.QueryRowContext(ctx, `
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
