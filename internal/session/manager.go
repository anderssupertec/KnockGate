package session

import (
	"sync"
	"time"
)

const maxSessionIDAttempts = 10

type Manager struct {
	mu              sync.RWMutex
	config          Config
	sessions        map[string]*Session
	deviceIndex     map[uint32]string
	connectionIndex map[string]string
}

func NewManager(config Config) (*Manager, error) {
	if err := config.Validate(); err != nil {
		return nil, ErrInvalidConfig
	}

	return newManager(config), nil
}

func NewDefaultManager() *Manager {
	return newManager(DefaultConfig())
}

func newManager(config Config) *Manager {
	return &Manager{
		config:          config,
		sessions:        make(map[string]*Session),
		deviceIndex:     make(map[uint32]string),
		connectionIndex: make(map[string]string),
	}
}

func (m *Manager) Config() Config {
	return m.config
}

func (m *Manager) Create(clientID uint32, connectionID string) (*Session, error) {
	if clientID == 0 {
		return nil, ErrInvalidClientID
	}

	if connectionID == "" {
		return nil, ErrControlConnectionEmpty
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if sessionID, exists := m.deviceIndex[clientID]; exists {
		existing, found := m.sessions[sessionID]
		if !found || existing == nil {
			delete(m.deviceIndex, clientID)
		} else {
			switch existing.State {
			case StateActive:
				return nil, ErrSessionAlreadyExists

			case StateDisconnected:
				if existing.ExpiresAt.IsZero() {
					return nil, ErrInvalidState
				}
				if time.Now().Before(existing.ExpiresAt) {
					return nil, ErrSessionAlreadyExists
				}
				m.expireAtLocked(existing, existing.ExpiresAt)

			case StateExpired, StateRevoked:
				delete(m.deviceIndex, clientID)

			default:
				return nil, ErrInvalidState
			}
		}
	}

	if m.connectionInUseLocked(connectionID, "") {
		return nil, ErrControlConnectionUsed
	}

	var sessionID string
	var err error

	for range maxSessionIDAttempts {
		sessionID, err = NewSessionID()
		if err != nil {
			return nil, err
		}

		if _, exists := m.sessions[sessionID]; !exists {
			break
		}

		sessionID = ""
	}

	if sessionID == "" {
		return nil, ErrInvalidSessionID
	}

	now := time.Now().UTC()

	newSession := &Session{
		ID:                  sessionID,
		ClientID:            clientID,
		State:               StateActive,
		CreatedAt:           now,
		LastHeartbeatAt:     now,
		ControlConnectionID: connectionID,
	}

	m.sessions[sessionID] = newSession
	m.deviceIndex[clientID] = sessionID
	m.connectionIndex[connectionID] = sessionID

	return cloneSession(newSession), nil
}

func (m *Manager) Get(sessionID string) (*Session, error) {
	if sessionID == "" {
		return nil, ErrInvalidSessionID
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		return nil, ErrSessionNotFound
	}

	return cloneSession(current), nil
}

func (m *Manager) GetByClientID(clientID uint32) (*Session, error) {
	if clientID == 0 {
		return nil, ErrInvalidClientID
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	sessionID, exists := m.deviceIndex[clientID]
	if !exists {
		return nil, ErrSessionNotFound
	}

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		return nil, ErrSessionNotFound
	}

	return cloneSession(current), nil
}

func (m *Manager) Reconnect(clientID uint32, connectionID string) (*Session, error) {
	if clientID == 0 {
		return nil, ErrInvalidClientID
	}

	if connectionID == "" {
		return nil, ErrControlConnectionEmpty
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	sessionID, exists := m.deviceIndex[clientID]
	if !exists {
		return nil, ErrSessionNotFound
	}

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		delete(m.deviceIndex, clientID)
		return nil, ErrSessionNotFound
	}

	switch current.State {
	case StateActive:
		return nil, ErrSessionAlreadyExists

	case StateDisconnected:
		if current.ExpiresAt.IsZero() {
			return nil, ErrInvalidState
		}
		if !time.Now().Before(current.ExpiresAt) {
			m.expireAtLocked(current, current.ExpiresAt)
			return nil, ErrSessionExpired
		}

	case StateExpired:
		return nil, ErrSessionExpired

	case StateRevoked:
		return nil, ErrSessionRevoked

	default:
		return nil, ErrInvalidState
	}

	if m.connectionInUseLocked(connectionID, current.ID) {
		return nil, ErrControlConnectionUsed
	}

	now := time.Now().UTC()

	current.State = StateActive
	current.ControlConnectionID = connectionID
	current.LastHeartbeatAt = now
	current.DisconnectedAt = time.Time{}
	current.ExpiresAt = time.Time{}
	current.TerminalAt = time.Time{}
	m.connectionIndex[connectionID] = current.ID

	return cloneSession(current), nil
}

func (m *Manager) Revoke(clientID uint32) error {
	if clientID == 0 {
		return ErrInvalidClientID
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	sessionID, exists := m.deviceIndex[clientID]
	if !exists {
		return ErrSessionNotFound
	}

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		delete(m.deviceIndex, clientID)
		return ErrSessionNotFound
	}

	switch current.State {
	case StateActive, StateDisconnected:
	case StateExpired:
		delete(m.deviceIndex, clientID)
		return ErrSessionExpired
	case StateRevoked:
		delete(m.deviceIndex, clientID)
		return ErrSessionRevoked
	default:
		return ErrInvalidState
	}

	now := time.Now().UTC()

	m.removeConnectionIndexLocked(current)
	current.State = StateRevoked
	current.ControlConnectionID = ""
	current.TerminalAt = now

	delete(m.deviceIndex, clientID)

	return nil
}

func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.sessions)
}

func (m *Manager) connectionInUseLocked(connectionID, exceptSessionID string) bool {
	sessionID, exists := m.connectionIndex[connectionID]
	if !exists {
		return false
	}

	if sessionID == exceptSessionID {
		return false
	}

	current, exists := m.sessions[sessionID]
	if !exists || current == nil || current.State != StateActive || current.ControlConnectionID != connectionID {
		delete(m.connectionIndex, connectionID)
		return false
	}

	return true
}

func (m *Manager) removeConnectionIndexLocked(current *Session) {
	if current == nil || current.ControlConnectionID == "" {
		return
	}

	if sessionID, exists := m.connectionIndex[current.ControlConnectionID]; exists && sessionID == current.ID {
		delete(m.connectionIndex, current.ControlConnectionID)
	}
}

func (m *Manager) expireAtLocked(current *Session, at time.Time) {
	if current == nil || current.State == StateExpired {
		return
	}

	m.removeConnectionIndexLocked(current)
	current.State = StateExpired
	current.ControlConnectionID = ""
	current.TerminalAt = at.UTC()

	if sessionID, exists := m.deviceIndex[current.ClientID]; exists && sessionID == current.ID {
		delete(m.deviceIndex, current.ClientID)
	}
}

func (m *Manager) cleanupTerminalLocked(now time.Time) {
	for sessionID, current := range m.sessions {
		if current == nil || (current.State != StateExpired && current.State != StateRevoked) {
			continue
		}

		if current.TerminalAt.IsZero() {
			current.TerminalAt = now
			continue
		}

		if !now.Before(current.TerminalAt.Add(m.config.TerminalRetention)) {
			delete(m.sessions, sessionID)
		}
	}
}

func cloneSession(source *Session) *Session {
	if source == nil {
		return nil
	}

	cloned := *source
	return &cloned
}
