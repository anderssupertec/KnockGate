package policy

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type Engine struct {
	repository EvaluationRepository
	now        func() time.Time
}

func NewEngine(repository EvaluationRepository) *Engine {
	return &Engine{repository: repository, now: func() time.Time { return time.Now().UTC() }}
}

// Evaluate always returns a DENY decision when the request or repository cannot be trusted.
// The returned error distinguishes an operational failure from a normal policy denial.
func (e *Engine) Evaluate(ctx context.Context, clientID uint32, resourceID string) (Decision, error) {
	if ctx == nil || clientID == 0 || !validResourceID(resourceID) {
		return Deny(ReasonInvalidRequest), ErrInvalidEvaluation
	}
	if err := ctx.Err(); err != nil {
		return Deny(ReasonStorageFailure), err
	}
	if e == nil || e.repository == nil {
		return Deny(ReasonStorageFailure), ErrRepositoryUnavailable
	}

	snapshot, err := e.repository.LoadEvaluationSnapshot(ctx, clientID, resourceID)
	if err != nil {
		return Deny(ReasonStorageFailure), fmt.Errorf("load policy evaluation snapshot: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Deny(ReasonStorageFailure), err
	}
	if !snapshot.DeviceFound {
		return Deny(ReasonDeviceNotFound), nil
	}
	if snapshot.DeviceStatus != "ACTIVE" {
		return Deny(ReasonDeviceInactive), nil
	}
	if snapshot.DeviceExpiresAt != nil && !e.now().Before(*snapshot.DeviceExpiresAt) {
		return Deny(ReasonDeviceExpired), nil
	}
	if !snapshot.ResourceFound {
		return Deny(ReasonResourceNotFound), nil
	}
	if err := snapshot.Resource.Validate(); err != nil {
		return Deny(ReasonResourceInvalid), errors.New("resource record failed validation")
	}
	if !snapshot.Resource.Enabled {
		return Deny(ReasonResourceDisabled), nil
	}
	if snapshot.Policy == nil {
		return Deny(ReasonPolicyMissing), nil
	}
	if err := snapshot.Policy.Validate(); err != nil {
		return Deny(ReasonStorageFailure), errors.New("policy record failed validation")
	}
	if snapshot.Policy.ClientID != clientID || snapshot.Policy.ResourceID != resourceID {
		return Deny(ReasonStorageFailure), errors.New("policy snapshot identity mismatch")
	}
	if snapshot.Policy.Effect == EffectDeny {
		return Deny(ReasonExplicitDeny), nil
	}
	return Decision{Effect: EffectAllow, Reason: ReasonAllowed}, nil
}
