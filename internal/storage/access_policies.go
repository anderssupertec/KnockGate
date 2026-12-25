package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/anderssupertec/KnockGate/internal/identity"
	"github.com/anderssupertec/KnockGate/internal/policy"
	"github.com/anderssupertec/KnockGate/internal/resource"
)

var ErrInvalidAccessPolicyRecord = errors.New("invalid access policy record")

func (s *Store) GetPolicy(ctx context.Context, clientID uint32, resourceID string) (policy.AccessPolicy, error) {
	if ctx == nil {
		return policy.AccessPolicy{}, errors.New("policy context is nil")
	}
	if clientID == 0 {
		return policy.AccessPolicy{}, ErrInvalidAccessPolicyRecord
	}
	var item policy.AccessPolicy
	err := s.WithDB(func(db *sql.DB) error {
		return scanPolicy(db.QueryRowContext(ctx, `SELECT client_id,resource_id,effect,created_at,updated_at FROM access_policies WHERE client_id=? AND resource_id=?`, clientID, resourceID), &item)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return policy.AccessPolicy{}, policy.ErrPolicyNotFound
	}
	if err != nil {
		return policy.AccessPolicy{}, err
	}
	return item, nil
}

func (s *Store) SetPolicy(ctx context.Context, item policy.AccessPolicy) error {
	if ctx == nil {
		return errors.New("policy context is nil")
	}
	if err := item.Validate(); err != nil {
		return ErrInvalidAccessPolicyRecord
	}
	return s.WithDB(func(db *sql.DB) error {
		_, err := db.ExecContext(ctx, `INSERT INTO access_policies (client_id,resource_id,effect,created_at,updated_at) VALUES (?,?,?,?,?) ON CONFLICT(client_id,resource_id) DO UPDATE SET effect=excluded.effect,updated_at=excluded.updated_at`,
			item.ClientID, item.ResourceID, string(item.Effect), item.CreatedAt.UnixMilli(), item.UpdatedAt.UnixMilli())
		if err != nil {
			return fmt.Errorf("cannot set access policy: %w", err)
		}
		return nil
	})
}

func (s *Store) DeletePolicy(ctx context.Context, clientID uint32, resourceID string) error {
	if ctx == nil {
		return errors.New("policy context is nil")
	}
	if clientID == 0 {
		return ErrInvalidAccessPolicyRecord
	}
	return s.WithDB(func(db *sql.DB) error {
		result, err := db.ExecContext(ctx, `DELETE FROM access_policies WHERE client_id=? AND resource_id=?`, clientID, resourceID)
		if err != nil {
			return fmt.Errorf("cannot delete access policy: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return policy.ErrPolicyNotFound
		}
		return nil
	})
}

func (s *Store) LoadEvaluationSnapshot(ctx context.Context, clientID uint32, resourceID string) (policy.EvaluationSnapshot, error) {
	if ctx == nil {
		return policy.EvaluationSnapshot{}, errors.New("evaluation context is nil")
	}
	if clientID == 0 {
		return policy.EvaluationSnapshot{}, ErrInvalidAccessPolicyRecord
	}
	var snapshot policy.EvaluationSnapshot
	err := s.WithDB(func(db *sql.DB) error {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var device identity.Device
		var created, updated int64
		var expires, revoked sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT client_id,name,status,created_at,updated_at,expires_at,revoked_at FROM devices WHERE client_id=?`, clientID).Scan(
			&device.ClientID, &device.Name, &device.Status, &created, &updated, &expires, &revoked)
		if err == nil {
			snapshot.DeviceFound = true
			device.CreatedAt = time.UnixMilli(created).UTC()
			device.UpdatedAt = time.UnixMilli(updated).UTC()
			device.ExpiresAt = nullableUnixMilliToTime(expires)
			device.RevokedAt = nullableUnixMilliToTime(revoked)
			snapshot.DeviceStatus = string(device.Status)
			snapshot.DeviceExpiresAt = device.ExpiresAt
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cannot read evaluation device: %w", err)
		}

		var item resource.Resource
		err = scanResource(tx.QueryRowContext(ctx, `SELECT resource_id,name,description,destination,protocol,port_start,port_end,enabled,created_at,updated_at FROM resources WHERE resource_id=?`, resourceID), &item)
		if err == nil {
			snapshot.ResourceFound = true
			snapshot.Resource = item
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cannot read evaluation resource: %w", err)
		}

		var accessPolicy policy.AccessPolicy
		err = scanPolicy(tx.QueryRowContext(ctx, `SELECT client_id,resource_id,effect,created_at,updated_at FROM access_policies WHERE client_id=? AND resource_id=?`, clientID, resourceID), &accessPolicy)
		if err == nil {
			snapshot.Policy = &accessPolicy
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cannot read evaluation policy: %w", err)
		}
		return tx.Commit()
	})
	if err != nil {
		return policy.EvaluationSnapshot{}, err
	}
	return snapshot, nil
}

func scanPolicy(row interface{ Scan(...any) error }, item *policy.AccessPolicy) error {
	var effect string
	var created, updated int64
	if err := row.Scan(&item.ClientID, &item.ResourceID, &effect, &created, &updated); err != nil {
		return err
	}
	item.Effect = policy.Effect(effect)
	item.CreatedAt = time.UnixMilli(created).UTC()
	item.UpdatedAt = time.UnixMilli(updated).UTC()
	if err := item.Validate(); err != nil {
		return fmt.Errorf("stored access policy is invalid: %w", err)
	}
	return nil
}
