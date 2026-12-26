package protocol

import (
	"errors"
	"fmt"
)

const (
	// ProtocolVersion identifies KnockGate Wire Protocol v1.
	ProtocolVersion uint8 = 0x01

	// MagicBytes identifies the 2-byte ASCII "KG" header prefix.
	MagicByte0 byte = 0x4B // 'K'
	MagicByte1 byte = 0x47 // 'G'

	// Packet types.
	PacketTypeKnock uint8 = 0x01
	PacketTypeProof uint8 = 0x02

	// Field and packet byte sizes.
	MagicSize         = 2
	VersionSize       = 1
	PacketTypeSize    = 1
	ClientIDSize      = 4
	AttemptIDSize     = 16
	SequenceIndexSize = 1
	HMACSize          = 32
	SecretSize        = 32

	HeaderSize      = MagicSize + VersionSize + PacketTypeSize + ClientIDSize + AttemptIDSize // 24 bytes
	KnockPacketSize = HeaderSize + SequenceIndexSize                                           // 25 bytes
	ProofPacketSize = HeaderSize + HMACSize                                                    // 56 bytes

	// Knock sequence length constraints.
	DefaultKnockLength = 16
	MinKnockLength     = 12
	MaxKnockLength     = 20

	// Provisioning constants.
	ProvisioningFormat   = "knockgate-provisioning"
	ProvisioningVersion  = 1
	TransportUDP         = "udp"
	MaxProvisioningBytes = 64 * 1024 // 64 KiB upper bound for provisioning JSON
)

// Domain separation labels (immutable ASCII constants, no null terminators).
const (
	domainPorts     = "knockgate-v1-ports"
	domainPort      = "knockgate-v1-port"
	domainProof     = "knockgate-v1-proof"
	domainProofPort = "knockgate-v1-proof-port"
)

// Sentinel errors for strict fail-closed validation.
var (
	ErrInvalidPacketLength     = errors.New("protocol: invalid packet length")
	ErrInvalidMagic            = errors.New("protocol: invalid magic header")
	ErrUnsupportedVersion      = errors.New("protocol: unsupported protocol version")
	ErrInvalidPacketType       = errors.New("protocol: unexpected packet type")
	ErrInvalidClientID         = errors.New("protocol: client_id must be non-zero")
	ErrInvalidAttemptID        = errors.New("protocol: attempt_id must not be all-zero")
	ErrInvalidSequenceLength   = errors.New("protocol: knock sequence length out of range [12..20]")
	ErrInvalidSequenceIndex    = errors.New("protocol: sequence index out of bounds")
	ErrInvalidSecretLength     = errors.New("protocol: K_knock must be exactly 32 bytes")
	ErrInvalidHMAC             = errors.New("protocol: invalid proof HMAC tag")
	ErrPortDerivationExhausted = errors.New("protocol: port derivation retry counter exhausted")
	ErrInvalidProvisioning     = errors.New("protocol: invalid provisioning document")
)

// AttemptID represents a 128-bit cryptographically random attempt identifier.
type AttemptID [AttemptIDSize]byte

// IsZero reports whether the AttemptID consists entirely of zero bytes.
func (a AttemptID) IsZero() bool {
	var zero AttemptID
	return a == zero
}

// KnockPacket represents a decoded 25-byte Knock UDP packet.
type KnockPacket struct {
	Version       uint8
	ClientID      uint32
	AttemptID     AttemptID
	SequenceIndex uint8
}

// ProofPacket represents a decoded 56-byte Proof UDP packet.
type ProofPacket struct {
	Version   uint8
	ClientID  uint32
	AttemptID AttemptID
	HMACTag   [HMACSize]byte
}

// ValidateKnockLength ensures knockLength is within [12..20].
func ValidateKnockLength(knockLength int) error {
	if knockLength < MinKnockLength || knockLength > MaxKnockLength {
		return fmt.Errorf("%w: got %d", ErrInvalidSequenceLength, knockLength)
	}
	return nil
}
