package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

type State string

const (
	StateActive       State = "ACTIVE"
	StateDisconnected State = "DISCONNECTED"
	StateExpired      State = "EXPIRED"
	StateRevoked      State = "REVOKED"
)

const (
	DefaultHeartbeatInterval = 10 * time.Second
	DefaultMissedHeartbeats  = 3
	DefaultDisconnectTimeout = 30 * time.Minute
	DefaultTerminalRetention = 5 * time.Minute

	maxDuration int64 = 1<<63 - 1
)

type Config struct {
	HeartbeatInterval time.Duration
	MissedHeartbeats  int
	DisconnectTimeout time.Duration
	TerminalRetention time.Duration
}

func DefaultConfig() Config {
	return Config{
		HeartbeatInterval: DefaultHeartbeatInterval,
		MissedHeartbeats:  DefaultMissedHeartbeats,
		DisconnectTimeout: DefaultDisconnectTimeout,
		TerminalRetention: DefaultTerminalRetention,
	}
}

func (c Config) Validate() error {
	if c.HeartbeatInterval <= 0 {
		return errors.New("heartbeat interval must be positive")
	}

	if c.MissedHeartbeats <= 0 {
		return errors.New("missed heartbeat threshold must be positive")
	}

	if c.DisconnectTimeout <= 0 {
		return errors.New("disconnect timeout must be positive")
	}

	if c.TerminalRetention <= 0 {
		return errors.New("terminal retention must be positive")
	}

	heartbeatInterval := int64(c.HeartbeatInterval)
	missedHeartbeats := int64(c.MissedHeartbeats)

	if missedHeartbeats > maxDuration/heartbeatInterval {
		return errors.New("heartbeat timeout exceeds maximum duration")
	}

	heartbeatTimeout := missedHeartbeats * heartbeatInterval
	disconnectTimeout := int64(c.DisconnectTimeout)
	terminalRetention := int64(c.TerminalRetention)

	if disconnectTimeout > maxDuration-heartbeatTimeout {
		return errors.New("combined session timeout exceeds maximum duration")
	}

	sessionTimeout := heartbeatTimeout + disconnectTimeout

	if terminalRetention > maxDuration-sessionTimeout {
		return errors.New("session retention period exceeds maximum duration")
	}

	return nil
}

type Session struct {
	ID                  string
	ClientID            uint32
	State               State
	CreatedAt           time.Time
	LastHeartbeatAt     time.Time
	DisconnectedAt      time.Time
	ExpiresAt           time.Time
	TerminalAt          time.Time
	ControlConnectionID string
}

func NewSessionID() (string, error) {
	var id [16]byte

	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}

	return hex.EncodeToString(id[:]), nil
}
