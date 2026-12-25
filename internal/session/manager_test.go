package session

import (
	"errors"
	"testing"
	"time"
)

func TestNewManager(t *testing.T) {
	manager, err := NewManager(DefaultConfig())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	if manager == nil {
		t.Fatal("expected manager, got nil")
	}

	if manager.Count() != 0 {
		t.Fatalf("expected zero sessions, got %d", manager.Count())
	}
}

func TestNewManagerRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{
			name: "zero heartbeat interval",
			config: Config{
				HeartbeatInterval: 0,
				MissedHeartbeats:  3,
				DisconnectTimeout: 30 * time.Minute,
				TerminalRetention: 5 * time.Minute,
			},
		},
		{
			name: "negative heartbeat interval",
			config: Config{
				HeartbeatInterval: -time.Second,
				MissedHeartbeats:  3,
				DisconnectTimeout: 30 * time.Minute,
				TerminalRetention: 5 * time.Minute,
			},
		},
		{
			name: "zero missed heartbeats",
			config: Config{
				HeartbeatInterval: 10 * time.Second,
				MissedHeartbeats:  0,
				DisconnectTimeout: 30 * time.Minute,
				TerminalRetention: 5 * time.Minute,
			},
		},
		{
			name: "zero disconnect timeout",
			config: Config{
				HeartbeatInterval: 10 * time.Second,
				MissedHeartbeats:  3,
				DisconnectTimeout: 0,
				TerminalRetention: 5 * time.Minute,
			},
		},
		{
			name: "zero terminal retention",
			config: Config{
				HeartbeatInterval: 10 * time.Second,
				MissedHeartbeats:  3,
				DisconnectTimeout: 30 * time.Minute,
				TerminalRetention: 0,
			},
		},
		{
			name: "heartbeat timeout overflow",
			config: Config{
				HeartbeatInterval: time.Duration(maxDuration),
				MissedHeartbeats:  2,
				DisconnectTimeout: time.Second,
				TerminalRetention: time.Second,
			},
		},
		{
			name: "combined timeout overflow",
			config: Config{
				HeartbeatInterval: time.Duration(maxDuration / 2),
				MissedHeartbeats:  1,
				DisconnectTimeout: time.Duration(maxDuration/2) + 1,
				TerminalRetention: time.Second,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewManager(test.config)

			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestCreateSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if created.ID == "" {
		t.Fatal("expected session ID")
	}

	if created.ClientID != 12345 {
		t.Fatalf("expected ClientID 12345, got %d", created.ClientID)
	}

	if created.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", created.State)
	}

	if created.ControlConnectionID != "connection-1" {
		t.Fatalf("unexpected connection ID: %s", created.ControlConnectionID)
	}

	if created.CreatedAt.IsZero() {
		t.Fatal("expected creation timestamp")
	}

	if created.LastHeartbeatAt.IsZero() {
		t.Fatal("expected heartbeat timestamp")
	}

	if manager.Count() != 1 {
		t.Fatalf("expected one session, got %d", manager.Count())
	}
}

func TestCreateRejectsInvalidInput(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Create(0, "connection-1")
	if !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}

	_, err = manager.Create(12345, "")
	if !errors.Is(err, ErrControlConnectionEmpty) {
		t.Fatalf("expected ErrControlConnectionEmpty, got %v", err)
	}
}

func TestCreateRejectsDuplicateActiveSession(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("first Create failed: %v", err)
	}

	_, err = manager.Create(12345, "connection-2")
	if !errors.Is(err, ErrSessionAlreadyExists) {
		t.Fatalf("expected ErrSessionAlreadyExists, got %v", err)
	}

	if manager.Count() != 1 {
		t.Fatalf("expected one session, got %d", manager.Count())
	}
}

func TestGetSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	retrieved, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if retrieved.ID != created.ID {
		t.Fatalf("expected session ID %s, got %s", created.ID, retrieved.ID)
	}

	if retrieved.ClientID != created.ClientID {
		t.Fatalf("expected ClientID %d, got %d", created.ClientID, retrieved.ClientID)
	}
}

func TestGetRejectsInvalidOrMissingSession(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Get("")
	if !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("expected ErrInvalidSessionID, got %v", err)
	}

	_, err = manager.Get("missing-session")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestGetByClientID(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	retrieved, err := manager.GetByClientID(12345)
	if err != nil {
		t.Fatalf("GetByClientID failed: %v", err)
	}

	if retrieved.ID != created.ID {
		t.Fatalf("expected session ID %s, got %s", created.ID, retrieved.ID)
	}
}

func TestGetByClientIDRejectsInvalidOrMissingClient(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.GetByClientID(0)
	if !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}

	_, err = manager.GetByClientID(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestGetReturnsCopy(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	created.State = StateRevoked
	created.ClientID = 99999

	stored, err := manager.GetByClientID(12345)
	if err != nil {
		t.Fatalf("GetByClientID failed: %v", err)
	}

	if stored.State != StateActive {
		t.Fatalf("external mutation changed stored state: %s", stored.State)
	}

	if stored.ClientID != 12345 {
		t.Fatalf("external mutation changed stored ClientID: %d", stored.ClientID)
	}
}

func TestReconnectSession(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	reconnected, err := manager.Reconnect(12345, "connection-2")
	if err != nil {
		t.Fatalf("Reconnect failed: %v", err)
	}

	if reconnected.ID != created.ID {
		t.Fatalf("expected original session ID %s, got %s", created.ID, reconnected.ID)
	}

	if reconnected.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", reconnected.State)
	}

	if reconnected.ControlConnectionID != "connection-2" {
		t.Fatalf("unexpected connection ID: %s", reconnected.ControlConnectionID)
	}

	if !reconnected.DisconnectedAt.IsZero() {
		t.Fatal("expected disconnected timestamp to be cleared")
	}

	if !reconnected.ExpiresAt.IsZero() {
		t.Fatal("expected expiration timestamp to be cleared")
	}

	if !reconnected.TerminalAt.IsZero() {
		t.Fatal("expected terminal timestamp to be cleared")
	}
}

func TestReconnectRejectsActiveSession(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	_, err = manager.Reconnect(12345, "connection-2")
	if !errors.Is(err, ErrSessionAlreadyExists) {
		t.Fatalf("expected ErrSessionAlreadyExists, got %v", err)
	}
}

func TestReconnectRejectsMissingSession(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Reconnect(12345, "connection-1")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestReconnectRejectsInvalidInput(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Reconnect(0, "connection-1")
	if !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}

	_, err = manager.Reconnect(12345, "")
	if !errors.Is(err, ErrControlConnectionEmpty) {
		t.Fatalf("expected ErrControlConnectionEmpty, got %v", err)
	}
}

func TestRevokeSession(t *testing.T) {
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

	if revoked.ControlConnectionID != "" {
		t.Fatal("expected control connection to be cleared")
	}

	if revoked.TerminalAt.IsZero() {
		t.Fatal("expected terminal timestamp")
	}

	_, err = manager.GetByClientID(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after revocation, got %v", err)
	}

	_, err = manager.Reconnect(12345, "connection-2")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after revocation, got %v", err)
	}
}

func TestCreateAfterSessionRevocation(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Revoke(12345); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	replacement, err := manager.Create(12345, "connection-2")
	if err != nil {
		t.Fatalf("Create after session revocation failed: %v", err)
	}

	if replacement.ID == created.ID {
		t.Fatal("expected a new session ID")
	}

	if replacement.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", replacement.State)
	}

	revoked, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get revoked session failed: %v", err)
	}

	if revoked.State != StateRevoked {
		t.Fatalf("expected original session to remain REVOKED, got %s", revoked.State)
	}

	if manager.Count() != 2 {
		t.Fatalf("expected two retained session records, got %d", manager.Count())
	}
}

func TestRevokeRejectsInvalidOrMissingClient(t *testing.T) {
	manager := NewDefaultManager()

	err := manager.Revoke(0)
	if !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("expected ErrInvalidClientID, got %v", err)
	}

	err = manager.Revoke(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestRevokeAfterRevocationReturnsNotFound(t *testing.T) {
	manager := NewDefaultManager()

	_, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Revoke(12345); err != nil {
		t.Fatalf("first Revoke failed: %v", err)
	}

	err = manager.Revoke(12345)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestCreateAfterDisconnectedSessionExpires(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	if err := manager.Disconnect(created.ID, "connection-1"); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	manager.mu.Lock()
	manager.sessions[created.ID].ExpiresAt = time.Now().Add(-time.Second)
	manager.mu.Unlock()

	replacement, err := manager.Create(12345, "connection-2")
	if err != nil {
		t.Fatalf("Create after expiration failed: %v", err)
	}

	if replacement.ID == created.ID {
		t.Fatal("expected a new session ID")
	}

	if replacement.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", replacement.State)
	}

	oldSession, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get old session failed: %v", err)
	}

	if oldSession.State != StateExpired {
		t.Fatalf("expected old session to be EXPIRED, got %s", oldSession.State)
	}

	if oldSession.TerminalAt.IsZero() {
		t.Fatal("expected terminal timestamp")
	}

	current, err := manager.GetByClientID(12345)
	if err != nil {
		t.Fatalf("GetByClientID failed: %v", err)
	}

	if current.ID != replacement.ID {
		t.Fatalf("expected new session %s, got %s", replacement.ID, current.ID)
	}
}

func TestCreateAfterExpiredSessionState(t *testing.T) {
	manager := NewDefaultManager()

	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager.mu.Lock()
	manager.sessions[created.ID].State = StateExpired
	manager.mu.Unlock()

	replacement, err := manager.Create(12345, "connection-2")
	if err != nil {
		t.Fatalf("Create after EXPIRED state failed: %v", err)
	}

	if replacement.ID == created.ID {
		t.Fatal("expected a new session ID")
	}

	if replacement.State != StateActive {
		t.Fatalf("expected ACTIVE state, got %s", replacement.State)
	}

	current, err := manager.GetByClientID(12345)
	if err != nil {
		t.Fatalf("GetByClientID failed: %v", err)
	}

	if current.ID != replacement.ID {
		t.Fatalf("expected new session %s, got %s", replacement.ID, current.ID)
	}
}

func TestSessionIDUniqueness(t *testing.T) {
	first, err := NewSessionID()
	if err != nil {
		t.Fatalf("first NewSessionID failed: %v", err)
	}

	second, err := NewSessionID()
	if err != nil {
		t.Fatalf("second NewSessionID failed: %v", err)
	}

	if first == second {
		t.Fatal("expected unique session IDs")
	}

	if len(first) != 32 {
		t.Fatalf("expected 32 hexadecimal characters, got %d", len(first))
	}
}
