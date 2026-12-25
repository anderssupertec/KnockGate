package session

import "errors"

var (
	ErrInvalidConfig          = errors.New("invalid session manager configuration")
	ErrInvalidClientID        = errors.New("invalid client ID")
	ErrInvalidSessionID       = errors.New("invalid session ID")
	ErrSessionNotFound        = errors.New("session not found")
	ErrSessionAlreadyExists   = errors.New("active session already exists for client")
	ErrSessionNotActive       = errors.New("session is not active")
	ErrSessionExpired         = errors.New("session has expired")
	ErrSessionRevoked         = errors.New("session has been revoked")
	ErrInvalidState           = errors.New("invalid session state")
	ErrInvalidHeartbeat       = errors.New("invalid heartbeat")
	ErrControlConnectionEmpty = errors.New("control connection ID is empty")
	ErrControlConnectionUsed  = errors.New("control connection is already assigned")
	ErrSessionMismatch        = errors.New("session does not match client identity")
)
