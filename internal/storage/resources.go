package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/anderssupertec/KnockGate/internal/resource"
)

var (
	ErrResourceInUse         = errors.New("resource is referenced by access policies")
	ErrInvalidResourceRecord = errors.New("invalid resource record")
)

func (s *Store) CreateResource(ctx context.Context, item resource.Resource) error {
	if ctx == nil {
		return errors.New("resource context is nil")
	}
	if err := item.Validate(); err != nil {
		return ErrInvalidResourceRecord
	}
	return s.WithDB(func(db *sql.DB) error {
		_, err := db.ExecContext(ctx, `INSERT INTO resources (resource_id,name,description,destination,protocol,port_start,port_end,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			item.ResourceID, item.Name, item.Description, item.Destination.String(), string(item.Protocol),
			item.PortStart, item.PortEnd, boolToInt(item.Enabled), item.CreatedAt.UnixMilli(), item.UpdatedAt.UnixMilli())
		if err != nil {
			return fmt.Errorf("cannot create resource: %w", err)
		}
		return nil
	})
}

func (s *Store) GetResource(ctx context.Context, id string) (resource.Resource, error) {
	if ctx == nil {
		return resource.Resource{}, errors.New("resource context is nil")
	}
	var item resource.Resource
	err := s.WithDB(func(db *sql.DB) error {
		return scanResource(db.QueryRowContext(ctx, `SELECT resource_id,name,description,destination,protocol,port_start,port_end,enabled,created_at,updated_at FROM resources WHERE resource_id=?`, id), &item)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return resource.Resource{}, resource.ErrResourceNotFound
	}
	if err != nil {
		return resource.Resource{}, err
	}
	return item, nil
}

func (s *Store) UpdateResource(ctx context.Context, item resource.Resource) error {
	if ctx == nil {
		return errors.New("resource context is nil")
	}
	if err := item.Validate(); err != nil {
		return ErrInvalidResourceRecord
	}
	return s.WithDB(func(db *sql.DB) error {
		result, err := db.ExecContext(ctx, `UPDATE resources SET name=?,description=?,destination=?,protocol=?,port_start=?,port_end=?,enabled=?,updated_at=? WHERE resource_id=?`,
			item.Name, item.Description, item.Destination.String(), string(item.Protocol), item.PortStart, item.PortEnd, boolToInt(item.Enabled), item.UpdatedAt.UnixMilli(), item.ResourceID)
		if err != nil {
			return fmt.Errorf("cannot update resource: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return resource.ErrResourceNotFound
		}
		return nil
	})
}

func (s *Store) DeleteResource(ctx context.Context, id string) error {
	if ctx == nil {
		return errors.New("resource context is nil")
	}
	return s.WithDB(func(db *sql.DB) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_policies WHERE resource_id=?`, id).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return ErrResourceInUse
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM resources WHERE resource_id=?`, id)
		if err != nil {
			return fmt.Errorf("cannot delete resource: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return resource.ErrResourceNotFound
		}
		return tx.Commit()
	})
}

func scanResource(row interface{ Scan(...any) error }, item *resource.Resource) error {
	var destination string
	var protocol string
	var enabled int
	var created, updated int64
	if err := row.Scan(&item.ResourceID, &item.Name, &item.Description, &destination, &protocol, &item.PortStart, &item.PortEnd, &enabled, &created, &updated); err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(destination)
	if err != nil {
		return fmt.Errorf("stored resource destination is invalid: %w", err)
	}
	item.Destination = prefix
	item.Protocol = resource.Protocol(protocol)
	item.Enabled = enabled == 1
	item.CreatedAt = time.UnixMilli(created).UTC()
	item.UpdatedAt = time.UnixMilli(updated).UTC()
	if err := item.Validate(); err != nil {
		return fmt.Errorf("stored resource record is invalid: %w", err)
	}
	return nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
