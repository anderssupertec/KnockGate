package storage

import (
	"context"
	"errors"
	"time"

	"github.com/anderssupertec/KnockGate/internal/identity"
)

type IdentityRepository struct {
	store *Store
}

func NewIdentityRepository(store *Store) *IdentityRepository {
	return &IdentityRepository{
		store: store,
	}
}

func (r *IdentityRepository) CreateDevice(
	ctx context.Context,
	device identity.Device,
) error {
	if r == nil || r.store == nil {
		return ErrStoreClosed
	}

	if err := device.Validate(); err != nil {
		return err
	}

	record := DeviceRecord{
		ClientID:  device.ClientID,
		Name:      device.Name,
		Status:    string(device.Status),
		CreatedAt: device.CreatedAt,
		UpdatedAt: device.UpdatedAt,
		ExpiresAt: device.ExpiresAt,
		RevokedAt: device.RevokedAt,
	}

	err := r.store.CreateDevice(ctx, record)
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
