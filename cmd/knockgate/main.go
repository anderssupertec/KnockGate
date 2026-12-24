package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/anderssupertec/KnockGate/internal/config"
)

var (
	version   = "dev"
	gitCommit = "unknown"
	buildDate = "unknown"
)

func main() {
	showVersion := flag.Bool("version", false, "Display version information")
	configPath := flag.String(
		"config",
		config.DefaultPath,
		"Path to the KnockGate configuration file",
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("KnockGate %s\n", version)
		fmt.Printf("Git commit: %s\n", gitCommit)
		fmt.Printf("Build date: %s\n", buildDate)
		return
	}

	absolutePath, err := filepath.Abs(*configPath)
	if err != nil {
		slog.Error("Cannot resolve configuration path", "error", err)
		os.Exit(1)
	}

	cfg, err := config.Load(absolutePath)
	if err != nil {
		slog.Error("Configuration loading failed", "error", err)
		os.Exit(1)
	}

	level := slog.LevelInfo

	switch cfg.Logging.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: level,
	}))

	slog.SetDefault(logger)

	logger.Info("KnockGate starting",
		"version", version,
		"commit", gitCommit,
		"build_date", buildDate,
	)

	logger.Info("Configuration loaded",
		"mode", cfg.Core.Mode,
		"heartbeat_interval", cfg.Core.HeartbeatInterval,
		"control_port", cfg.Network.ControlPort,
	)

	logger.Info("KnockGate Core initialized")
}
