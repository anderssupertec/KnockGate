package resource

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxNameLength        = 128
	MaxDescriptionLength = 1024
)

type Protocol string

const (
	ProtocolTCP Protocol = "TCP"
	ProtocolUDP Protocol = "UDP"
)

var (
	ErrInvalidResource       = errors.New("invalid resource")
	ErrResourceNotFound      = errors.New("resource not found")
	ErrResourceAlreadyExists = errors.New("resource already exists")
	ErrRepositoryUnavailable = errors.New("resource repository unavailable")
)

type Resource struct {
	ResourceID  string
	Name        string
	Description string
	Destination netip.Prefix
	Protocol    Protocol
	PortStart   uint16
	PortEnd     uint16
	Enabled     bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func NewResourceID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate resource ID: %w", err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(id[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func ParseDestination(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, ErrInvalidResource
	}
	if address, err := netip.ParseAddr(value); err == nil {
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.IsValid() {
		return netip.Prefix{}, ErrInvalidResource
	}
	prefix = prefix.Masked()
	if prefix.Bits() == 0 {
		return netip.Prefix{}, ErrInvalidResource
	}
	return prefix, nil
}

func (r Resource) Validate() error {
	if !validResourceID(r.ResourceID) || !utf8.ValidString(r.Name) ||
		strings.TrimSpace(r.Name) == "" || utf8.RuneCountInString(r.Name) > MaxNameLength ||
		!utf8.ValidString(r.Description) || utf8.RuneCountInString(r.Description) > MaxDescriptionLength ||
		!r.Destination.IsValid() || r.Destination != r.Destination.Masked() || r.Destination.Bits() == 0 ||
		(r.Protocol != ProtocolTCP && r.Protocol != ProtocolUDP) ||
		r.PortStart == 0 || r.PortEnd == 0 || r.PortStart > r.PortEnd ||
		r.CreatedAt.IsZero() || r.UpdatedAt.IsZero() || r.UpdatedAt.Before(r.CreatedAt) {
		return ErrInvalidResource
	}
	return nil
}

func validResourceID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(compact)
	return err == nil && len(decoded) == 16 && strings.ToLower(value) == value
}
