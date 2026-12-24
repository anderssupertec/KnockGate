package storage

import (
	"context"
	"database/sql"
	"errors"
	"sync"
)

var (
	ErrStoreClosed  = errors.New("storage is closed")
	ErrNilOperation = errors.New("storage operation is nil")
)

type Store struct {
	db     *sql.DB
	mu     sync.RWMutex
	closed bool
}

func OpenStore(ctx context.Context, path string) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	db, err := OpenSQLite(path)
	if err != nil {
		return nil, err
	}

	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db: db,
	}, nil
}

// WithDB executes an operation while preventing concurrent store closure.
// The callback must not retain the database pointer after returning.
func (s *Store) WithDB(operation func(*sql.DB) error) error {
	if s == nil {
		return ErrStoreClosed
	}

	if operation == nil {
		return ErrNilOperation
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	return operation(s.db)
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true

	if s.db == nil {
		return nil
	}

	return s.db.Close()
}
