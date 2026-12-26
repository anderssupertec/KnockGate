package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

	for _, table := range []string{"schema_metadata", "devices", "resources", "access_policies", "device_credentials"} {
		var name string

		err := db.QueryRow(`
			SELECT name
			FROM sqlite_master
			WHERE type = 'table' AND name = ?
		`, table).Scan(&name)

		if err != nil {
			t.Fatalf("table %q was not created: %v", table, err)
		}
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

	newerVersion := currentSchemaVersion + 1

	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", newerVersion)); err != nil {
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

func noOpMigration(context.Context, *sql.Tx) error {
	return nil
}

func migrationSequence(first migration) []migration {
	return []migration{
		first,
		{
			version: 2,
			name:    "second_migration",
			up:      noOpMigration,
		},
		{
			version: 3,
			name:    "third_migration",
			up:      noOpMigration,
		},
		{
			version: 4,
			name:    "fourth_migration",
			up:      noOpMigration,
		},
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	expectedErr := errors.New("simulated migration failure")

	testMigrations := migrationSequence(migration{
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
	})

	err = migrateWithMigrations(context.Background(), db, testMigrations)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("migration error = %v, want %v", err, expectedErr)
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
				{version: 1, name: "first", up: noOpMigration},
				{version: 1, name: "duplicate", up: noOpMigration},
				{version: 3, name: "third", up: noOpMigration},
			},
		},
		{
			name: "missing implementation",
			migrations: []migration{
				{version: 1, name: "missing_handler", up: nil},
				{version: 2, name: "second", up: noOpMigration},
				{version: 3, name: "third", up: noOpMigration},
			},
		},
		{
			name: "empty name",
			migrations: []migration{
				{version: 1, name: "", up: noOpMigration},
				{version: 2, name: "second", up: noOpMigration},
				{version: 3, name: "third", up: noOpMigration},
			},
		},
		{
			name: "wrong version",
			migrations: []migration{
				{version: 2, name: "wrong_version", up: noOpMigration},
				{version: 2, name: "second", up: noOpMigration},
				{version: 3, name: "third", up: noOpMigration},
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

	testMigrations := migrationSequence(migration{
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
	})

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

func TestMigrateUpgradesExistingVersionTwoDatabase(t *testing.T) {
	db, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer db.Close()

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := initializeSchema(context.Background(), tx); err != nil {
		t.Fatal(err)
	}
	if err := createDevicesTable(context.Background(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`PRAGMA user_version = 2`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec(`INSERT INTO devices (client_id,name,status,created_at,updated_at) VALUES (42,'existing','ACTIVE',100,100)`); err != nil {
		t.Fatalf("cannot seed existing device: %v", err)
	}
	if err := migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate() error = %v", err)
	}

	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 4 {
		t.Fatalf("schema version = %d, want 4", version)
	}
	var deviceName string
	if err := db.QueryRow(`SELECT name FROM devices WHERE client_id = 42`).Scan(&deviceName); err != nil {
		t.Fatal(err)
	}
	if deviceName != "existing" {
		t.Fatalf("existing device name = %q, want existing", deviceName)
	}
}
