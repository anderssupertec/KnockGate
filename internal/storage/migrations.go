package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const currentSchemaVersion = 1

type migration struct {
	version int
	name    string
	up      func(context.Context, *sql.Tx) error
}

var migrations = []migration{
	{
		version: 1,
		name:    "initialize_schema",
		up:      initializeSchema,
	},
}

func migrate(ctx context.Context, db *sql.DB) error {
	return migrateWithMigrations(ctx, db, migrations)
}

func validateMigrations(migrationList []migration) error {
	if len(migrationList) != currentSchemaVersion {
		return fmt.Errorf(
			"migration count %d does not match schema version %d",
			len(migrationList),
			currentSchemaVersion,
		)
	}

	for i, item := range migrationList {
		expectedVersion := i + 1

		if item.version != expectedVersion {
			return fmt.Errorf(
				"invalid migration sequence: expected version %d, got %d",
				expectedVersion,
				item.version,
			)
		}

		if item.name == "" {
			return fmt.Errorf("migration %d has an empty name", item.version)
		}

		if item.up == nil {
			return fmt.Errorf("migration %d has no implementation", item.version)
		}
	}

	return nil
}

func migrateWithMigrations(
	ctx context.Context,
	db *sql.DB,
	migrationList []migration,
) error {
	if db == nil {
		return errors.New("database is nil")
	}

	if ctx == nil {
		return errors.New("migration context is nil")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := validateMigrations(migrationList); err != nil {
		return err
	}

	var currentVersion int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&currentVersion); err != nil {
		return fmt.Errorf("cannot read database schema version: %w", err)
	}

	if currentVersion > currentSchemaVersion {
		return fmt.Errorf(
			"database schema version %d is newer than supported version %d",
			currentVersion,
			currentSchemaVersion,
		)
	}

	for _, item := range migrationList {
		if item.version <= currentVersion {
			continue
		}

		if err := ctx.Err(); err != nil {
			return err
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("cannot begin migration %q: %w", item.name, err)
		}

		if err := item.up(ctx, tx); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %q failed: %w", item.name, err)
		}

		if err := ctx.Err(); err != nil {
			_ = tx.Rollback()
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			fmt.Sprintf("PRAGMA user_version = %d", item.version),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("cannot update schema version for migration %q: %w", item.name, err)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("cannot commit migration %q: %w", item.name, err)
		}

		currentVersion = item.version
	}

	if currentVersion != currentSchemaVersion {
		return fmt.Errorf(
			"migration sequence ended at version %d, expected %d",
			currentVersion,
			currentSchemaVersion,
		)
	}

	return nil
}

func initializeSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE schema_metadata (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("cannot create schema_metadata table: %w", err)
	}

	return nil
}
