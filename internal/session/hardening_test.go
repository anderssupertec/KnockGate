package session

import (
	"errors"
	"testing"
	"time"
)

func TestLateHeartbeatCannotReviveSession(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	timeout := manager.heartbeatTimeout()
	manager.mu.Lock()
	manager.sessions[created.ID].LastHeartbeatAt = time.Now().UTC().Add(-timeout - time.Second)
	manager.mu.Unlock()

	err = manager.Heartbeat(created.ID, "connection-1")
	if !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("expected ErrSessionNotActive, got %v", err)
	}

	current, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if current.State != StateDisconnected {
		t.Fatalf("expected DISCONNECTED state, got %s", current.State)
	}
	if current.ControlConnectionID != "" {
		t.Fatal("expected control connection to be cleared")
	}
}

func TestLateHeartbeatExpiresSessionAfterDisconnectRetention(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager.mu.Lock()
	manager.sessions[created.ID].LastHeartbeatAt = time.Now().UTC().Add(
		-manager.heartbeatTimeout() - manager.config.DisconnectTimeout - time.Second,
	)
	manager.mu.Unlock()

	err = manager.Heartbeat(created.ID, "connection-1")
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	current, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if current.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", current.State)
	}
	if current.TerminalAt.IsZero() {
		t.Fatal("expected terminal timestamp")
	}
}

func TestCreateUsesLogicalExpirationTimeForRetention(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	manager.mu.Lock()
	expiration := time.Now().UTC().Add(-time.Minute)
	manager.sessions[created.ID].ExpiresAt = expiration
	manager.mu.Unlock()

	if _, err := manager.Create(12345, "connection-2"); err != nil {
		t.Fatalf("Create after expiration failed: %v", err)
	}

	old, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get old session failed: %v", err)
	}
	if old.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", old.State)
	}
	if !old.TerminalAt.Equal(expiration) {
		t.Fatalf("expected TerminalAt %v, got %v", expiration, old.TerminalAt)
	}
}

func TestReconnectUsesLogicalExpirationTimeForRetention(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	manager.mu.Lock()
	expiration := time.Now().UTC().Add(-time.Minute)
	manager.sessions[created.ID].ExpiresAt = expiration
	manager.mu.Unlock()

	_, err = manager.Reconnect(12345, "connection-2")
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	old, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get old session failed: %v", err)
	}
	if !old.TerminalAt.Equal(expiration) {
		t.Fatalf("expected TerminalAt %v, got %v", expiration, old.TerminalAt)
	}
}

func TestControlConnectionCannotBeShared(t *testing.T) {
	manager := NewDefaultManager()
	if _, err := manager.Create(12345, "connection-1"); err != nil {
		t.Fatalf("first Create failed: %v", err)
	}

	_, err := manager.Create(67890, "connection-1")
	if !errors.Is(err, ErrControlConnectionUsed) {
		t.Fatalf("expected ErrControlConnectionUsed, got %v", err)
	}
}

func TestControlConnectionCanBeReusedAfterDisconnect(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	if _, err := manager.Create(67890, "connection-1"); err != nil {
		t.Fatalf("Create after disconnect failed: %v", err)
	}
}

func TestReconnectRejectsConnectionUsedByAnotherSession(t *testing.T) {
	manager := NewDefaultManager()
	first, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("first Create failed: %v", err)
	}
	if _, err := manager.Create(67890, "connection-2"); err != nil {
		t.Fatalf("second Create failed: %v", err)
	}
	if err := manager.Disconnect(first.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	_, err = manager.Reconnect(12345, "connection-2")
	if !errors.Is(err, ErrControlConnectionUsed) {
		t.Fatalf("expected ErrControlConnectionUsed, got %v", err)
	}
}

func TestRevokeRejectsInvalidSessionState(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager.mu.Lock()
	manager.sessions[created.ID].State = State("UNKNOWN")
	manager.mu.Unlock()

	err = manager.Revoke(12345)
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}
}
