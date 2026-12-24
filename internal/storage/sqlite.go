package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

const (
	driverName      = "sqlite3"
	maxOpenConns    = 1
	busyTimeout     = 5 * time.Second
	connectionLimit = 5 * time.Second
)

func OpenSQLite(path string) (*sql.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is empty")
	}

	dsn := path

	if path != ":memory:" {
		absolutePath, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("cannot resolve database path: %w", err)
		}

		dsn = (&url.URL{
			Scheme: "file",
			Path:   filepath.ToSlash(absolutePath),
		}).String()
	}

	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("cannot open SQLite database: %w", err)
	}

	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxOpenConns)

	ctx, cancel := context.WithTimeout(context.Background(), connectionLimit)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("SQLite connection failed: %w", err)
	}

	if err := configureSQLite(ctx, db, path == ":memory:"); err != nil {
		db.Close()
		return nil, err
	}

	return db, nil
}

func configureSQLite(ctx context.Context, db *sql.DB, inMemory bool) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
	}

	if !inMemory {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL")
	}

	for _, pragma := range pragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("SQLite initialization failed (%s): %w", pragma, err)
		}
	}

	return nil
}
