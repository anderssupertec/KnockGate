package storage

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/KnockGate/internal/policy"
	"github.com/anderssupertec/KnockGate/internal/resource"
)

func testResource(t *testing.T, enabled bool) resource.Resource {
	t.Helper()
	now := time.Now().UTC()
	id, err := resource.NewResourceID()
	if err != nil {
		t.Fatal(err)
	}
	return resource.Resource{ResourceID: id, Name: "SSH", Description: "Administrative SSH", Destination: netip.MustParsePrefix("192.0.2.10/32"), Protocol: resource.ProtocolTCP, PortStart: 22, PortEnd: 22, Enabled: enabled, CreatedAt: now, UpdatedAt: now}
}

func testActiveDevice(t *testing.T, store *Store, clientID uint32) {
	t.Helper()
	now := time.Now().UTC()
	err := store.CreateDevice(context.Background(), DeviceRecord{ClientID: clientID, Name: "test-device", Status: DeviceStatusActive, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatalf("CreateDevice() error = %v", err)
	}
}

func TestResourceStorageLifecycle(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	item := testResource(t, true)
	if err := store.CreateResource(context.Background(), item); err != nil {
		t.Fatalf("CreateResource() error = %v", err)
	}
	got, err := store.GetResource(context.Background(), item.ResourceID)
	if err != nil {
		t.Fatalf("GetResource() error = %v", err)
	}
	if got.Destination.String() != "192.0.2.10/32" || !got.Enabled {
		t.Fatalf("unexpected resource: %+v", got)
	}
	got.Enabled = false
	got.UpdatedAt = got.UpdatedAt.Add(time.Second)
	if err := store.UpdateResource(context.Background(), got); err != nil {
		t.Fatalf("UpdateResource() error = %v", err)
	}
	got, err = store.GetResource(context.Background(), item.ResourceID)
	if err != nil || got.Enabled {
		t.Fatalf("updated resource=%+v err=%v", got, err)
	}
	if err := store.DeleteResource(context.Background(), item.ResourceID); err != nil {
		t.Fatalf("DeleteResource() error = %v", err)
	}
	if _, err := store.GetResource(context.Background(), item.ResourceID); !errors.Is(err, resource.ErrResourceNotFound) {
		t.Fatalf("GetResource() error = %v, want not found", err)
	}
}

func TestPolicyStorageAndEvaluationSnapshot(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const clientID = 77
	testActiveDevice(t, store, clientID)
	item := testResource(t, true)
	if err := store.CreateResource(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	access := policy.AccessPolicy{ClientID: clientID, ResourceID: item.ResourceID, Effect: policy.EffectAllow, CreatedAt: now, UpdatedAt: now}
	if err := store.SetPolicy(context.Background(), access); err != nil {
		t.Fatalf("SetPolicy() error = %v", err)
	}
	got, err := store.GetPolicy(context.Background(), clientID, item.ResourceID)
	if err != nil || got.Effect != policy.EffectAllow {
		t.Fatalf("GetPolicy()=%+v err=%v", got, err)
	}
	snapshot, err := store.LoadEvaluationSnapshot(context.Background(), clientID, item.ResourceID)
	if err != nil {
		t.Fatalf("LoadEvaluationSnapshot() error = %v", err)
	}
	if !snapshot.DeviceFound || !snapshot.ResourceFound || snapshot.Policy == nil || snapshot.Policy.Effect != policy.EffectAllow {
		t.Fatalf("incomplete snapshot: %+v", snapshot)
	}
	if err := store.DeleteResource(context.Background(), item.ResourceID); !errors.Is(err, ErrResourceInUse) {
		t.Fatalf("DeleteResource() error=%v, want ErrResourceInUse", err)
	}
	if err := store.DeletePolicy(context.Background(), clientID, item.ResourceID); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteResource(context.Background(), item.ResourceID); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyStorageRejectsUnknownForeignKeys(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	item := testResource(t, true)
	if err := store.CreateResource(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	access := policy.AccessPolicy{ClientID: 999, ResourceID: item.ResourceID, Effect: policy.EffectAllow, CreatedAt: now, UpdatedAt: now}
	if err := store.SetPolicy(context.Background(), access); err == nil {
		t.Fatal("SetPolicy accepted an unknown device")
	}
}
