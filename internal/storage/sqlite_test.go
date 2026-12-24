package storage

import (
	"context"
	"testing"
)

func TestOpenSQLiteMemory(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() failed: %v", err)
	}
	defer db.Close()

	var version string
	if err := db.QueryRow("SELECT sqlite_version()").Scan(&version); err != nil {
		t.Fatalf("cannot query SQLite version: %v", err)
	}

	if version == "" {
		t.Fatal("SQLite returned an empty version")
	}

	t.Logf("SQLite version: %s", version)
}

func TestSQLiteForeignKeysEnabled(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() failed: %v", err)
	}
	defer db.Close()

	var enabled int
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&enabled); err != nil {
		t.Fatalf("cannot query foreign_keys: %v", err)
	}

	if enabled != 1 {
		t.Fatalf("foreign_keys is disabled: %d", enabled)
	}
}

func TestSQLiteBusyTimeout(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() failed: %v", err)
	}
	defer db.Close()

	var timeout int
	if err := db.QueryRow("PRAGMA busy_timeout").Scan(&timeout); err != nil {
		t.Fatalf("cannot query busy_timeout: %v", err)
	}

	if timeout != 5000 {
		t.Fatalf("unexpected busy_timeout: %d", timeout)
	}
}

func TestOpenSQLiteRejectsEmptyPath(t *testing.T) {
	if _, err := OpenSQLite(""); err == nil {
		t.Fatal("OpenSQLite() accepted an empty path")
	}
}

func TestSQLiteContextCancellation(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() failed: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := db.PingContext(ctx); err == nil {
		t.Fatal("PingContext() succeeded with a cancelled context")
	}
}
