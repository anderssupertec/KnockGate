package policy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/KnockGate/internal/resource"
)

type evaluationRepo struct {
	snapshot EvaluationSnapshot
	err      error
}

func (r evaluationRepo) LoadEvaluationSnapshot(context.Context, uint32, string) (EvaluationSnapshot, error) {
	return r.snapshot, r.err
}

func validSnapshot() EvaluationSnapshot {
	now := time.Now().UTC()
	return EvaluationSnapshot{
		DeviceFound: true, DeviceStatus: "ACTIVE",
		ResourceFound: true,
		Resource:      resource.Resource{ResourceID: "123e4567-e89b-42d3-a456-426614174000", Name: "SSH", Destination: netip.MustParsePrefix("192.0.2.1/32"), Protocol: resource.ProtocolTCP, PortStart: 22, PortEnd: 22, Enabled: true, CreatedAt: now, UpdatedAt: now},
		Policy:        &AccessPolicy{ClientID: 7, ResourceID: "123e4567-e89b-42d3-a456-426614174000", Effect: EffectAllow, CreatedAt: now, UpdatedAt: now},
	}
}

func TestEngineDecisionMatrix(t *testing.T) {
	base := validSnapshot()
	tests := []struct {
		name   string
		mutate func(*EvaluationSnapshot)
		want   Effect
		reason DecisionReason
	}{
		{"allow", func(*EvaluationSnapshot) {}, EffectAllow, ReasonAllowed},
		{"device missing", func(s *EvaluationSnapshot) { s.DeviceFound = false }, EffectDeny, ReasonDeviceNotFound},
		{"device inactive", func(s *EvaluationSnapshot) { s.DeviceStatus = "DISABLED" }, EffectDeny, ReasonDeviceInactive},
		{"resource missing", func(s *EvaluationSnapshot) { s.ResourceFound = false }, EffectDeny, ReasonResourceNotFound},
		{"resource disabled", func(s *EvaluationSnapshot) { s.Resource.Enabled = false }, EffectDeny, ReasonResourceDisabled},
		{"policy missing", func(s *EvaluationSnapshot) { s.Policy = nil }, EffectDeny, ReasonPolicyMissing},
		{"explicit deny", func(s *EvaluationSnapshot) { s.Policy.Effect = EffectDeny }, EffectDeny, ReasonExplicitDeny},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot := base
			test.mutate(&snapshot)
			engine := NewEngine(evaluationRepo{snapshot: snapshot})
			decision, err := engine.Evaluate(context.Background(), 7, snapshot.Resource.ResourceID)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Effect != test.want || decision.Reason != test.reason {
				t.Fatalf("decision = %+v, want %s/%s", decision, test.want, test.reason)
			}
		})
	}
}

func TestEngineFailsClosed(t *testing.T) {
	engine := NewEngine(evaluationRepo{err: errors.New("database unavailable")})
	decision, err := engine.Evaluate(context.Background(), 7, "123e4567-e89b-42d3-a456-426614174000")
	if err == nil || decision.Effect != EffectDeny || decision.Reason != ReasonStorageFailure {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}

func TestEngineRejectsInvalidRequest(t *testing.T) {
	engine := NewEngine(validSnapshotRepo())
	decision, err := engine.Evaluate(context.Background(), 0, "bad")
	if !errors.Is(err, ErrInvalidEvaluation) || decision.Effect != EffectDeny {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}

type snapshotRepo struct{}

func (snapshotRepo) LoadEvaluationSnapshot(context.Context, uint32, string) (EvaluationSnapshot, error) {
	return validSnapshot(), nil
}
func validSnapshotRepo() EvaluationRepository { return snapshotRepo{} }

func TestEngineRejectsExpiredDevice(t *testing.T) {
	snapshot := validSnapshot()
	expired := time.Now().UTC().Add(-time.Second)
	snapshot.DeviceExpiresAt = &expired
	engine := NewEngine(evaluationRepo{snapshot: snapshot})
	decision, err := engine.Evaluate(context.Background(), 7, snapshot.Resource.ResourceID)
	if err != nil || decision.Reason != ReasonDeviceExpired || decision.Effect != EffectDeny {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
}
