package policy

import (
	"context"
	"errors"
	"time"
)

type Manager struct{ repository Repository }

func NewManager(repository Repository) *Manager { return &Manager{repository: repository} }

func (m *Manager) Set(ctx context.Context, clientID uint32, resourceID string, effect Effect) (AccessPolicy, error) {
	if err := m.validate(ctx); err != nil {
		return AccessPolicy{}, err
	}
	if clientID == 0 || !validResourceID(resourceID) || (effect != EffectAllow && effect != EffectDeny) {
		return AccessPolicy{}, ErrInvalidPolicy
	}
	current, err := m.repository.GetPolicy(ctx, clientID, resourceID)
	now := time.Now().UTC()
	created := now
	if err == nil {
		created = current.CreatedAt
	} else if !errors.Is(err, ErrPolicyNotFound) {
		return AccessPolicy{}, err
	}
	item := AccessPolicy{ClientID: clientID, ResourceID: resourceID, Effect: effect, CreatedAt: created, UpdatedAt: now}
	if err := item.Validate(); err != nil {
		return AccessPolicy{}, err
	}
	if err := m.repository.SetPolicy(ctx, item); err != nil {
		return AccessPolicy{}, err
	}
	return item, nil
}

func (m *Manager) Get(ctx context.Context, clientID uint32, resourceID string) (AccessPolicy, error) {
	if err := m.validate(ctx); err != nil {
		return AccessPolicy{}, err
	}
	if clientID == 0 || !validResourceID(resourceID) {
		return AccessPolicy{}, ErrInvalidPolicy
	}
	return m.repository.GetPolicy(ctx, clientID, resourceID)
}

func (m *Manager) Delete(ctx context.Context, clientID uint32, resourceID string) error {
	if err := m.validate(ctx); err != nil {
		return err
	}
	if clientID == 0 || !validResourceID(resourceID) {
		return ErrInvalidPolicy
	}
	return m.repository.DeletePolicy(ctx, clientID, resourceID)
}

func (m *Manager) validate(ctx context.Context) error {
	if ctx == nil || m == nil || m.repository == nil {
		return ErrRepositoryUnavailable
	}
	return ctx.Err()
}
