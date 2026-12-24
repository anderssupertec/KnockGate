package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestOpenStoreInitializesDatabase(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}
	defer store.Close()

	err = store.WithDB(func(db *sql.DB) error {
		var version int
		if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return err
		}

		if version != currentSchemaVersion {
			t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
		}

		return nil
	})

	if err != nil {
		t.Fatalf("WithDB() error = %v", err)
	}
}

func TestStoreCloseIsIdempotent(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestStoreRejectsAccessAfterClose(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	err = store.WithDB(func(*sql.DB) error {
		return nil
	})

	if !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("WithDB() error = %v, want %v", err, ErrStoreClosed)
	}
}

func TestStoreRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	store, err := OpenStore(ctx, ":memory:")
	if store != nil {
		store.Close()
		t.Fatal("OpenStore() returned a store for a cancelled context")
	}

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenStore() error = %v, want %v", err, context.Canceled)
	}
}

func TestStoreCloseNilReceiver(t *testing.T) {
	var store *Store

	if err := store.Close(); err != nil {
		t.Fatalf("Close() on nil receiver error = %v", err)
	}
}

func TestStoreWithDBNilReceiver(t *testing.T) {
	var store *Store

	err := store.WithDB(func(*sql.DB) error {
		return nil
	})

	if !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("WithDB() error = %v, want %v", err, ErrStoreClosed)
	}
}

func TestStoreWithDBRejectsNilOperation(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}
	defer store.Close()

	err = store.WithDB(nil)
	if !errors.Is(err, ErrNilOperation) {
		t.Fatalf("WithDB() error = %v, want %v", err, ErrNilOperation)
	}
}

func TestStoreCloseWaitsForActiveOperation(t *testing.T) {
	store, err := OpenStore(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("OpenStore() error = %v", err)
	}

	operationStarted := make(chan struct{})
	releaseOperation := make(chan struct{})
	operationFinished := make(chan struct{})

	go func() {
		defer close(operationFinished)

		_ = store.WithDB(func(*sql.DB) error {
			close(operationStarted)
			<-releaseOperation
			return nil
		})
	}()

	<-operationStarted

	closeFinished := make(chan error, 1)

	go func() {
		closeFinished <- store.Close()
	}()

	select {
	case err := <-closeFinished:
		t.Fatalf("Close() returned before active operation finished: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(releaseOperation)

	select {
	case <-operationFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("database operation did not finish")
	}

	select {
	case err := <-closeFinished:
		if err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close() did not finish")
	}
}

func TestStoreReopenPreservesDatabase(t *testing.T) {
	path := t.TempDir() + "/knockgate.db"
	ctx := context.Background()

	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatalf("first OpenStore() error = %v", err)
	}

	err = store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`
			INSERT INTO schema_metadata (key, value)
			VALUES ('recovery_test', 'persistent')
		`)
		return err
	})
	if err != nil {
		t.Fatalf("cannot write test data: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}

	store, err = OpenStore(ctx, path)
	if err != nil {
		t.Fatalf("second OpenStore() error = %v", err)
	}
	defer store.Close()

	err = store.WithDB(func(db *sql.DB) error {
		var value string
		if err := db.QueryRow(
			"SELECT value FROM schema_metadata WHERE key = ?",
			"recovery_test",
		).Scan(&value); err != nil {
			return err
		}

		if value != "persistent" {
			t.Fatalf("stored value = %q, want persistent", value)
		}

		var version int
		if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return err
		}

		if version != currentSchemaVersion {
			t.Fatalf("schema version = %d, want %d", version, currentSchemaVersion)
		}

		return nil
	})

	if err != nil {
		t.Fatalf("reopened database verification failed: %v", err)
	}
}
