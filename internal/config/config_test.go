package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "knockgate.json")

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("cannot write test configuration: %v", err)
	}

	return path
}

const validConfig = `{
	"version": 1,
	"core": {
		"mode": "BOOTSTRAP",
		"heartbeat_interval": "30s"
	},
	"network": {
		"control_port": 39450
	},
	"logging": {
		"level": "info"
	}
}`

func TestLoadValidConfig(t *testing.T) {
	path := writeConfig(t, validConfig)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() returned unexpected error: %v", err)
	}

	if cfg.Version != CurrentVersion {
		t.Errorf("unexpected version: %d", cfg.Version)
	}

	if cfg.Core.Mode != "BOOTSTRAP" {
		t.Errorf("unexpected mode: %s", cfg.Core.Mode)
	}

	if cfg.Core.HeartbeatInterval != 30*time.Second {
		t.Errorf("unexpected heartbeat interval: %v", cfg.Core.HeartbeatInterval)
	}

	if cfg.Network.ControlPort != 39450 {
		t.Errorf("unexpected control port: %d", cfg.Network.ControlPort)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	content := strings.Replace(
		validConfig,
		`"level": "info"`,
		`"level": "info", "unexpected": true`,
		1,
	)

	path := writeConfig(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("Load() accepted an unknown field")
	}
}

func TestLoadRejectsInvalidMode(t *testing.T) {
	content := strings.Replace(
		validConfig,
		"BOOTSTRAP",
		"UNKNOWN",
		1,
	)

	path := writeConfig(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("Load() accepted an invalid mode")
	}
}

func TestLoadRejectsUnsupportedVersion(t *testing.T) {
	content := strings.Replace(
		validConfig,
		`"version": 1`,
		`"version": 99`,
		1,
	)

	path := writeConfig(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("Load() accepted an unsupported version")
	}
}

func TestLoadRejectsInvalidDuration(t *testing.T) {
	content := strings.Replace(
		validConfig,
		"30s",
		"invalid",
		1,
	)

	path := writeConfig(t, content)

	if _, err := Load(path); err == nil {
		t.Fatal("Load() accepted an invalid duration")
	}
}

func TestLoadRejectsTrailingJSON(t *testing.T) {
	path := writeConfig(t, validConfig+` {}`)

	if _, err := Load(path); err == nil {
		t.Fatal("Load() accepted multiple JSON values")
	}
}

func TestLoadRejectsRelativePath(t *testing.T) {
	if _, err := Load("config/knockgate.json"); err == nil {
		t.Fatal("Load() accepted a relative path")
	}
}

func TestValidateAddress(t *testing.T) {
	valid := []string{
		"127.0.0.1",
		"192.0.2.1",
		"2001:db8::1",
	}

	for _, address := range valid {
		if err := ValidateAddress(address); err != nil {
			t.Errorf("valid address %q rejected: %v", address, err)
		}
	}

	invalid := []string{
		"",
		"example.com",
		"999.999.999.999",
	}

	for _, address := range invalid {
		if err := ValidateAddress(address); err == nil {
			t.Errorf("invalid address %q accepted", address)
		}
	}
}
