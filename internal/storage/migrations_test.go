package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestMigrateCreatesInitialSchema(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	if err := migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate() error = %v", err)
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("cannot read schema version: %v", err)
	}

	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}

	var tableName string
	err = db.QueryRow(`
		SELECT name
		FROM sqlite_master
		WHERE type = 'table' AND name = 'schema_metadata'
	`).Scan(&tableName)

	if err != nil {
		t.Fatalf("schema_metadata table was not created: %v", err)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	ctx := context.Background()

	if err := migrate(ctx, db); err != nil {
		t.Fatalf("first migrate() error = %v", err)
	}

	if err := migrate(ctx, db); err != nil {
		t.Fatalf("second migrate() error = %v", err)
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("cannot read schema version: %v", err)
	}

	if version != currentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
	}
}

func TestMigrateRejectsNewerSchemaVersion(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	const newerVersion = currentSchemaVersion + 1

	if _, err := db.Exec("PRAGMA user_version = 2"); err != nil {
		t.Fatalf("cannot set schema version: %v", err)
	}

	err = migrate(context.Background(), db)
	if err == nil {
		t.Fatal("migrate() expected an error for a newer schema version")
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("cannot read schema version: %v", err)
	}

	if version != newerVersion {
		t.Fatalf("schema version changed to %d, want %d", version, newerVersion)
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	expectedErr := errors.New("simulated migration failure")

	testMigrations := []migration{
		{
			version: 1,
			name:    "failing_migration",
			up: func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, `
					CREATE TABLE rollback_test (
						id INTEGER PRIMARY KEY
					)
				`); err != nil {
					return err
				}

				return expectedErr
			},
		},
	}

	err = migrateWithMigrations(context.Background(), db, testMigrations)
	if err == nil {
		t.Fatal("migration expected an error")
	}

	if !errors.Is(err, expectedErr) {
		t.Fatalf("migration error = %v, want wrapped error %v", err, expectedErr)
	}

	var count int
	err = db.QueryRow(`
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table' AND name = 'rollback_test'
	`).Scan(&count)

	if err != nil {
		t.Fatalf("cannot inspect schema: %v", err)
	}

	if count != 0 {
		t.Fatal("table exists after failed migration")
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("cannot read schema version: %v", err)
	}

	if version != 0 {
		t.Fatalf("schema version = %d after rollback, want 0", version)
	}
}

func TestMigrateRejectsNilDatabase(t *testing.T) {
	err := migrate(context.Background(), nil)
	if err == nil {
		t.Fatal("migrate() expected an error for nil database")
	}
}

var _ *sql.DB

func TestValidateMigrationsRejectsInvalidSequence(t *testing.T) {
	tests := []struct {
		name       string
		migrations []migration
	}{
		{
			name:       "missing migration",
			migrations: []migration{},
		},
		{
			name: "duplicate version",
			migrations: []migration{
				{version: 1, name: "first", up: initializeSchema},
				{version: 1, name: "duplicate", up: initializeSchema},
			},
		},
		{
			name: "missing implementation",
			migrations: []migration{
				{version: 1, name: "missing_handler", up: nil},
			},
		},
		{
			name: "empty name",
			migrations: []migration{
				{version: 1, name: "", up: initializeSchema},
			},
		},
		{
			name: "wrong version",
			migrations: []migration{
				{version: 2, name: "wrong_version", up: initializeSchema},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateMigrations(test.migrations); err == nil {
				t.Fatal("validateMigrations() expected an error")
			}
		})
	}
}

func TestCancelledMigrationRollsBack(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{})

	testMigrations := []migration{
		{
			version: 1,
			name:    "cancelled_migration",
			up: func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, `
					CREATE TABLE cancelled_test (
						id INTEGER PRIMARY KEY
					)
				`); err != nil {
					return err
				}

				close(started)
				<-ctx.Done()

				return ctx.Err()
			},
		},
	}

	result := make(chan error, 1)

	go func() {
		result <- migrateWithMigrations(ctx, db, testMigrations)
	}()

	<-started
	cancel()

	err = <-result
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("migration error = %v, want context.Canceled", err)
	}

	var count int
	if err := db.QueryRow(`
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table' AND name = 'cancelled_test'
	`).Scan(&count); err != nil {
		t.Fatalf("cannot inspect schema: %v", err)
	}

	if count != 0 {
		t.Fatal("table exists after cancelled migration")
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("cannot read schema version: %v", err)
	}

	if version != 0 {
		t.Fatalf("schema version = %d after cancellation, want 0", version)
	}
}
