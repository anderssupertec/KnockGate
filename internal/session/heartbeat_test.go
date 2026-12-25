package session

import (
	"errors"
	"testing"
	"time"
)

func TestHeartbeatUpdatesTimestamp(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	time.Sleep(10 * time.Millisecond)

	if err := manager.Heartbeat(created.ID, "connection-1"); err != nil {
		t.Fatalf("Heartbeat failed: %v", err)
	}

	updated, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if !updated.LastHeartbeatAt.After(created.LastHeartbeatAt) {
		t.Fatal("expected heartbeat timestamp to advance")
	}
}

func TestHeartbeatRejectsInvalidInput(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	err = manager.Heartbeat("", "connection-1")
	if !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("expected ErrInvalidSessionID, got %v", err)
	}

	err = manager.Heartbeat(created.ID, "")
	if !errors.Is(err, ErrControlConnectionEmpty) {
		t.Fatalf("expected ErrControlConnectionEmpty, got %v", err)
	}
}

func TestHeartbeatRejectsWrongConnection(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	err = manager.Heartbeat(created.ID, "connection-2")
	if !errors.Is(err, ErrSessionMismatch) {
		t.Fatalf("expected ErrSessionMismatch, got %v", err)
	}
}

func TestHeartbeatRejectsDisconnectedSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	err = manager.Heartbeat(created.ID, "connection-1")
	if !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("expected ErrSessionNotActive, got %v", err)
	}
}

func TestHeartbeatRejectsMissingSession(t *testing.T) {
	manager := NewDefaultManager()

	err := manager.Heartbeat("missing-session", "connection-1")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestDisconnectSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	disconnected, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if disconnected.State != StateDisconnected {
		t.Fatalf("expected DISCONNECTED state, got %s", disconnected.State)
	}

	if disconnected.DisconnectedAt.IsZero() {
		t.Fatal("expected disconnected timestamp")
	}

	if disconnected.ExpiresAt.IsZero() {
		t.Fatal("expected expiration timestamp")
	}

	if disconnected.ControlConnectionID != "" {
		t.Fatal("expected control connection to be cleared")
	}
}

func TestDisconnectRejectsWrongConnection(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	err = manager.Disconnect(created.ID, "connection-2")
	if !errors.Is(err, ErrSessionMismatch) {
		t.Fatalf("expected ErrSessionMismatch, got %v", err)
	}
}

func TestMonitorDisconnectsAfterHeartbeatTimeout(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	timeout := time.Duration(manager.config.MissedHeartbeats) *
		manager.config.HeartbeatInterval

	manager.Monitor(created.LastHeartbeatAt.Add(timeout - time.Nanosecond))

	beforeTimeout, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if beforeTimeout.State != StateActive {
		t.Fatalf("expected ACTIVE before timeout, got %s", beforeTimeout.State)
	}

	manager.Monitor(created.LastHeartbeatAt.Add(timeout))

	afterTimeout, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if afterTimeout.State != StateDisconnected {
		t.Fatalf("expected DISCONNECTED at timeout, got %s", afterTimeout.State)
	}
}

func TestMonitorExpiresDisconnectedSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	disconnectedAt := time.Now().UTC().Add(-time.Hour)

	manager.mu.Lock()
	current := manager.sessions[created.ID]
	current.State = StateDisconnected
	current.DisconnectedAt = disconnectedAt
	current.ExpiresAt = disconnectedAt.Add(manager.config.DisconnectTimeout)
	current.ControlConnectionID = ""
	manager.mu.Unlock()

	manager.Monitor(disconnectedAt.Add(manager.config.DisconnectTimeout - time.Nanosecond))

	beforeExpiry, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if beforeExpiry.State != StateDisconnected {
		t.Fatalf("expected DISCONNECTED before expiry, got %s", beforeExpiry.State)
	}

	manager.Monitor(disconnectedAt.Add(manager.config.DisconnectTimeout))

	expired, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if expired.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", expired.State)
	}

	_, err = manager.GetByClientID(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after expiration, got %v", err)
	}
}

func TestMonitorImmediatelyExpiresSessionAfterFullTimeout(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	heartbeatTimeout := time.Duration(manager.config.MissedHeartbeats) *
		manager.config.HeartbeatInterval

	fullTimeout := heartbeatTimeout + manager.config.DisconnectTimeout

	monitorTime := created.LastHeartbeatAt.Add(fullTimeout + time.Second)

	manager.Monitor(monitorTime)

	expired, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if expired.State != StateExpired {
		t.Fatalf("expected EXPIRED state after full timeout, got %s", expired.State)
	}

	expectedDisconnectedAt := created.LastHeartbeatAt.Add(heartbeatTimeout)
	if !expired.DisconnectedAt.Equal(expectedDisconnectedAt) {
		t.Fatalf(
			"expected DisconnectedAt %v, got %v",
			expectedDisconnectedAt,
			expired.DisconnectedAt,
		)
	}

	expectedExpiresAt := expectedDisconnectedAt.Add(manager.config.DisconnectTimeout)
	if !expired.ExpiresAt.Equal(expectedExpiresAt) {
		t.Fatalf(
			"expected ExpiresAt %v, got %v",
			expectedExpiresAt,
			expired.ExpiresAt,
		)
	}

	_, err = manager.GetByClientID(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after expiration, got %v", err)
	}
}

func TestMonitorDoesNotExpireActiveSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager.Monitor(created.LastHeartbeatAt.Add(time.Second))

	current, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if current.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", current.State)
	}
}

func TestMonitorDoesNotMoveTimeBackward(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager.Monitor(created.LastHeartbeatAt.Add(-time.Minute))

	current, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if current.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", current.State)
	}
}

func TestReconnectRejectsExpiredSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	manager.mu.Lock()
	manager.sessions[created.ID].ExpiresAt = time.Now().UTC().Add(-time.Second)
	manager.mu.Unlock()

	_, err = manager.Reconnect(12345, "connection-2")
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	expired, getErr := manager.Get(created.ID)
	if getErr != nil {
		t.Fatalf("Get failed: %v", getErr)
	}

	if expired.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", expired.State)
	}
}

func TestMonitorDoesNotRevokeRevokedSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Revoke(12345); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	revoked, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if revoked.State != StateRevoked {
		t.Fatalf("expected REVOKED state, got %s", revoked.State)
	}

	manager.Monitor(revoked.TerminalAt.Add(manager.Config().TerminalRetention - time.Second))

	stored, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed before retention timeout: %v", err)
	}

	if stored.State != StateRevoked {
		t.Fatalf("expected REVOKED state, got %s", stored.State)
	}

	manager.Monitor(revoked.TerminalAt.Add(manager.Config().TerminalRetention))

	_, err = manager.Get(created.ID)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after retention timeout, got %v", err)
	}
}

func TestMonitorRetainsExpiredSessionUntilRetentionTimeout(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	config := manager.Config()
	heartbeatTimeout := time.Duration(config.MissedHeartbeats) * config.HeartbeatInterval

	expirationTime := created.LastHeartbeatAt.
		Add(heartbeatTimeout).
		Add(config.DisconnectTimeout)

	manager.Monitor(expirationTime)

	expired, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed before retention timeout: %v", err)
	}

	if expired.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", expired.State)
	}

	if manager.Count() != 1 {
		t.Fatalf("expected Count() = 1, got %d", manager.Count())
	}

	beforeCleanup := expired.TerminalAt.Add(config.TerminalRetention - time.Second)
	manager.Monitor(beforeCleanup)

	retained, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed before retention timeout: %v", err)
	}

	if retained.State != StateExpired {
		t.Fatalf("expected EXPIRED state, got %s", retained.State)
	}

	if manager.Count() != 1 {
		t.Fatalf("expected Count() = 1 before cleanup, got %d", manager.Count())
	}

	manager.Monitor(expired.TerminalAt.Add(config.TerminalRetention))

	_, err = manager.Get(created.ID)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after retention timeout, got %v", err)
	}

	if manager.Count() != 0 {
		t.Fatalf("expected Count() = 0 after cleanup, got %d", manager.Count())
	}
}
