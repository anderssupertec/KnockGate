package resource

import "context"

type Repository interface {
	CreateResource(context.Context, Resource) error
	GetResource(context.Context, string) (Resource, error)
	UpdateResource(context.Context, Resource) error
	DeleteResource(context.Context, string) error
}

type Registry struct {
	repository Repository
}

func NewRegistry(repository Repository) *Registry {
	return &Registry{repository: repository}
}

func (r *Registry) Create(ctx context.Context, input Resource) (Resource, error) {
	if err := r.validate(ctx); err != nil {
		return Resource{}, err
	}
	id, err := NewResourceID()
	if err != nil {
		return Resource{}, err
	}
	now := timeNowUTC()
	input.ResourceID = id
	input.CreatedAt = now
	input.UpdatedAt = now
	input.Destination = input.Destination.Masked()
	if err := input.Validate(); err != nil {
		return Resource{}, err
	}
	if err := r.repository.CreateResource(ctx, input); err != nil {
		return Resource{}, err
	}
	return input, nil
}

func (r *Registry) Get(ctx context.Context, id string) (Resource, error) {
	if err := r.validate(ctx); err != nil {
		return Resource{}, err
	}
	if !validResourceID(id) {
		return Resource{}, ErrInvalidResource
	}
	return r.repository.GetResource(ctx, id)
}

func (r *Registry) Update(ctx context.Context, input Resource) error {
	if err := r.validate(ctx); err != nil {
		return err
	}
	if !validResourceID(input.ResourceID) {
		return ErrInvalidResource
	}
	current, err := r.repository.GetResource(ctx, input.ResourceID)
	if err != nil {
		return err
	}
	input.CreatedAt = current.CreatedAt
	input.UpdatedAt = timeNowUTC()
	input.Destination = input.Destination.Masked()
	if err := input.Validate(); err != nil {
		return err
	}
	return r.repository.UpdateResource(ctx, input)
}

func (r *Registry) Delete(ctx context.Context, id string) error {
	if err := r.validate(ctx); err != nil {
		return err
	}
	if !validResourceID(id) {
		return ErrInvalidResource
	}
	return r.repository.DeleteResource(ctx, id)
}

func (r *Registry) validate(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidResource
	}
	if r == nil || r.repository == nil {
		return ErrRepositoryUnavailable
	}
	return ctx.Err()
}
