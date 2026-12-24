package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	CurrentVersion = 1
	DefaultPath    = "config/knockgate.json"
	MaxFileSize    = 1 << 20 // 1 MiB
)

type Config struct {
	Version int           `json:"version"`
	Core    CoreConfig    `json:"core"`
	Network NetworkConfig `json:"network"`
	Logging LoggingConfig `json:"logging"`
}

type CoreConfig struct {
	Mode              string        `json:"mode"`
	HeartbeatInterval time.Duration `json:"-"`
}

type NetworkConfig struct {
	ControlPort uint16 `json:"control_port"`
}

type LoggingConfig struct {
	Level string `json:"level"`
}

type fileConfig struct {
	Version int `json:"version"`
	Core    struct {
		Mode              string `json:"mode"`
		HeartbeatInterval string `json:"heartbeat_interval"`
	} `json:"core"`
	Network NetworkConfig `json:"network"`
	Logging LoggingConfig `json:"logging"`
}

func Default() Config {
	return Config{
		Version: CurrentVersion,
		Core: CoreConfig{
			Mode:              "BOOTSTRAP",
			HeartbeatInterval: 30 * time.Second,
		},
		Network: NetworkConfig{
			ControlPort: 39450,
		},
		Logging: LoggingConfig{
			Level: "info",
		},
	}
}

func (c Config) Validate() error {
	if c.Version != CurrentVersion {
		return fmt.Errorf("unsupported configuration version: %d", c.Version)
	}

	switch c.Core.Mode {
	case "BOOTSTRAP", "NORMAL", "DEGRADED", "OFF":
	default:
		return fmt.Errorf("invalid core mode: %q", c.Core.Mode)
	}

	if c.Core.HeartbeatInterval < 5*time.Second ||
		c.Core.HeartbeatInterval > 5*time.Minute {
		return errors.New("heartbeat interval must be between 5 seconds and 5 minutes")
	}

	if c.Network.ControlPort == 0 {
		return errors.New("control port must be between 1 and 65535")
	}

	switch strings.ToLower(c.Logging.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid logging level: %q", c.Logging.Level)
	}

	return nil
}

func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, errors.New("configuration path is empty")
	}

	cleanPath := filepath.Clean(path)
	if !filepath.IsAbs(cleanPath) {
		return Config{}, errors.New("configuration path must be absolute")
	}

	file, err := os.Open(cleanPath)
	if err != nil {
		return Config{}, fmt.Errorf("cannot open configuration file: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("cannot inspect configuration file: %w", err)
	}

	if !info.Mode().IsRegular() {
		return Config{}, errors.New("configuration path is not a regular file")
	}

	if info.Size() > MaxFileSize {
		return Config{}, errors.New("configuration file exceeds maximum size")
	}

	data, err := io.ReadAll(io.LimitReader(file, MaxFileSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("cannot read configuration file: %w", err)
	}

	if len(data) > MaxFileSize {
		return Config{}, errors.New("configuration file exceeds maximum size")
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var raw fileConfig
	if err := decoder.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("invalid configuration JSON: %w", err)
	}

	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, errors.New("configuration contains multiple JSON values")
		}
		return Config{}, fmt.Errorf("unexpected data after configuration: %w", err)
	}

	heartbeatInterval, err := time.ParseDuration(raw.Core.HeartbeatInterval)
	if err != nil {
		return Config{}, fmt.Errorf("invalid heartbeat interval: %w", err)
	}

	cfg := Config{
		Version: raw.Version,
		Core: CoreConfig{
			Mode:              raw.Core.Mode,
			HeartbeatInterval: heartbeatInterval,
		},
		Network: raw.Network,
		Logging: raw.Logging,
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("configuration validation failed: %w", err)
	}

	return cfg, nil
}

func ValidateAddress(address string) error {
	if net.ParseIP(address) == nil {
		return fmt.Errorf("invalid IP address: %q", address)
	}

	return nil
}
