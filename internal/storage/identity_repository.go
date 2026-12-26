package storage

import (
	"context"
	"errors"
	"time"

	"github.com/anderssupertec/KnockGate/internal/identity"
	"github.com/anderssupertec/KnockGate/internal/securestore"
)

type IdentityRepository struct {
	store *Store
}

func NewIdentityRepository(store *Store) *IdentityRepository {
	return &IdentityRepository{store: store}
}

func (r *IdentityRepository) CreateDeviceWithCredential(
	ctx context.Context,
	device identity.Device,
	credential securestore.EncryptedValue,
) error {
	if r == nil || r.store == nil {
		return ErrStoreClosed
	}
	if err := device.Validate(); err != nil {
		return err
	}
	if credential.Version == 0 || len(credential.Nonce) != 12 || len(credential.Ciphertext) < 48 {
		return identity.ErrCredentialUnavailable
	}

	err := r.store.CreateDeviceWithCredential(ctx, DeviceRecord{
		ClientID:  device.ClientID,
		Name:      device.Name,
		Status:    string(device.Status),
		CreatedAt: device.CreatedAt,
		UpdatedAt: device.UpdatedAt,
		ExpiresAt: device.ExpiresAt,
		RevokedAt: device.RevokedAt,
	}, DeviceCredentialRecord{
		ClientID:   device.ClientID,
		Version:    credential.Version,
		Nonce:      append([]byte(nil), credential.Nonce...),
		Ciphertext: append([]byte(nil), credential.Ciphertext...),
		CreatedAt:  device.CreatedAt,
	})
	if errors.Is(err, ErrDeviceAlreadyExists) {
		return identity.ErrClientIDCollision
	}
	return err
}

func (r *IdentityRepository) GetDevice(
	ctx context.Context,
	clientID uint32,
) (identity.Device, error) {
	if r == nil || r.store == nil {
		return identity.Device{}, ErrStoreClosed
	}
	record, err := r.store.GetDevice(ctx, clientID)
	if errors.Is(err, ErrDeviceNotFound) {
		return identity.Device{}, identity.ErrDeviceNotFound
	}
	if err != nil {
		return identity.Device{}, err
	}
	return identity.Device{
		ClientID:  record.ClientID,
		Name:      record.Name,
		Status:    identity.DeviceStatus(record.Status),
		CreatedAt: record.CreatedAt,
		UpdatedAt: record.UpdatedAt,
		ExpiresAt: record.ExpiresAt,
		RevokedAt: record.RevokedAt,
	}, nil
}

func (r *IdentityRepository) GetDeviceCredential(
	ctx context.Context,
	clientID uint32,
) (securestore.EncryptedValue, error) {
	if r == nil || r.store == nil {
		return securestore.EncryptedValue{}, ErrStoreClosed
	}
	record, err := r.store.GetDeviceCredential(ctx, clientID)
	if errors.Is(err, ErrDeviceNotFound) {
		return securestore.EncryptedValue{}, identity.ErrCredentialUnavailable
	}
	if err != nil {
		return securestore.EncryptedValue{}, err
	}
	return securestore.EncryptedValue{
		Version:    record.Version,
		Nonce:      append([]byte(nil), record.Nonce...),
		Ciphertext: append([]byte(nil), record.Ciphertext...),
	}, nil
}

func (r *IdentityRepository) UpdateDeviceStatus(
	ctx context.Context,
	clientID uint32,
	expectedStatus identity.DeviceStatus,
	newStatus identity.DeviceStatus,
	updatedAt time.Time,
	revokedAt *time.Time,
) error {
	if r == nil || r.store == nil {
		return ErrStoreClosed
	}
	err := r.store.UpdateDeviceStatus(
		ctx,
		clientID,
		string(expectedStatus),
		string(newStatus),
		updatedAt,
		revokedAt,
	)
	if errors.Is(err, ErrDeviceNotFound) {
		return identity.ErrDeviceNotFound
	}
	if errors.Is(err, ErrDeviceStateConflict) {
		return identity.ErrInvalidStateTransition
	}
	return err
}
