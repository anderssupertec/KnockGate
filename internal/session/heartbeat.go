package session

import "time"

// Heartbeat records a heartbeat received over the current control connection.
// The timestamp is assigned by the server. Heartbeats received after the
// configured timeout cannot revive a disconnected session.
func (m *Manager) Heartbeat(sessionID, connectionID string) error {
	if sessionID == "" {
		return ErrInvalidSessionID
	}

	if connectionID == "" {
		return ErrControlConnectionEmpty
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		return ErrSessionNotFound
	}

	switch current.State {
	case StateDisconnected:
		return ErrSessionNotActive
	case StateExpired:
		return ErrSessionExpired
	case StateRevoked:
		return ErrSessionRevoked
	case StateActive:
	default:
		return ErrInvalidState
	}

	if current.ControlConnectionID != connectionID {
		return ErrSessionMismatch
	}

	now := time.Now().UTC()
	if now.Before(current.LastHeartbeatAt) {
		return ErrInvalidHeartbeat
	}

	heartbeatDeadline := current.LastHeartbeatAt.Add(m.heartbeatTimeout())
	if !now.Before(heartbeatDeadline) {
		m.markDisconnectedLocked(current, heartbeatDeadline)
		if !now.Before(current.ExpiresAt) {
			m.expireAtLocked(current, current.ExpiresAt)
			return ErrSessionExpired
		}
		return ErrSessionNotActive
	}

	current.LastHeartbeatAt = now

	return nil
}

// Disconnect marks a session as disconnected when its control connection
// is explicitly closed or lost. Repeated disconnect calls are idempotent.
func (m *Manager) Disconnect(sessionID, connectionID string) error {
	if sessionID == "" {
		return ErrInvalidSessionID
	}

	if connectionID == "" {
		return ErrControlConnectionEmpty
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	current, exists := m.sessions[sessionID]
	if !exists || current == nil {
		return ErrSessionNotFound
	}

	switch current.State {
	case StateDisconnected:
		return nil
	case StateExpired:
		return ErrSessionExpired
	case StateRevoked:
		return ErrSessionRevoked
	case StateActive:
	default:
		return ErrInvalidState
	}

	if current.ControlConnectionID != connectionID {
		return ErrSessionMismatch
	}

	now := time.Now().UTC()
	if now.Before(current.LastHeartbeatAt) {
		return ErrInvalidHeartbeat
	}

	heartbeatDeadline := current.LastHeartbeatAt.Add(m.heartbeatTimeout())
	if !now.Before(heartbeatDeadline) {
		m.markDisconnectedLocked(current, heartbeatDeadline)
		if !now.Before(current.ExpiresAt) {
			m.expireAtLocked(current, current.ExpiresAt)
			return ErrSessionExpired
		}
		return ErrSessionNotActive
	}

	m.markDisconnectedLocked(current, now)

	return nil
}

// Monitor checks heartbeat timeouts, expires disconnected sessions,
// and removes terminal session records after the retention period.
// It should be called periodically by the service responsible for session
// lifecycle monitoring.
func (m *Manager) Monitor(now time.Time) {
	now = now.UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, current := range m.sessions {
		if current == nil {
			continue
		}

		switch current.State {
		case StateActive:
			heartbeatDeadline := current.LastHeartbeatAt.Add(m.heartbeatTimeout())
			if !now.Before(heartbeatDeadline) {
				m.markDisconnectedLocked(current, heartbeatDeadline)
				if !now.Before(current.ExpiresAt) {
					m.expireAtLocked(current, current.ExpiresAt)
				}
			}

		case StateDisconnected:
			if !current.ExpiresAt.IsZero() && !now.Before(current.ExpiresAt) {
				m.expireAtLocked(current, current.ExpiresAt)
			}
		}
	}

	m.cleanupTerminalLocked(now)
}

func (m *Manager) heartbeatTimeout() time.Duration {
	return time.Duration(m.config.MissedHeartbeats) * m.config.HeartbeatInterval
}

func (m *Manager) markDisconnectedLocked(current *Session, at time.Time) {
	m.removeConnectionIndexLocked(current)
	current.State = StateDisconnected
	current.DisconnectedAt = at.UTC()
	current.ExpiresAt = current.DisconnectedAt.Add(m.config.DisconnectTimeout)
	current.ControlConnectionID = ""
}
