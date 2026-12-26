package protocol

import (
	"encoding/binary"
	"fmt"
)

// MarshalKnock serializes a KnockPacket into a fixed 25-byte Big Endian buffer.
func MarshalKnock(pkt KnockPacket) ([KnockPacketSize]byte, error) {
	var out [KnockPacketSize]byte

	if pkt.Version == 0 {
		pkt.Version = ProtocolVersion
	}
	if pkt.Version != ProtocolVersion {
		return out, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, pkt.Version)
	}
	if pkt.ClientID == 0 {
		return out, ErrInvalidClientID
	}
	if pkt.AttemptID.IsZero() {
		return out, ErrInvalidAttemptID
	}
	if int(pkt.SequenceIndex) >= MaxKnockLength {
		return out, fmt.Errorf("%w: %d", ErrInvalidSequenceIndex, pkt.SequenceIndex)
	}

	out[0] = MagicByte0
	out[1] = MagicByte1
	out[2] = pkt.Version
	out[3] = PacketTypeKnock
	binary.BigEndian.PutUint32(out[4:8], pkt.ClientID)
	copy(out[8:24], pkt.AttemptID[:])
	out[24] = pkt.SequenceIndex

	return out, nil
}

// ParseKnock validates and parses a raw UDP payload as a 25-byte KnockPacket.
func ParseKnock(buf []byte) (KnockPacket, error) {
	var pkt KnockPacket

	if len(buf) != KnockPacketSize {
		return pkt, fmt.Errorf("%w: expected %d, got %d", ErrInvalidPacketLength, KnockPacketSize, len(buf))
	}
	if buf[0] != MagicByte0 || buf[1] != MagicByte1 {
		return pkt, ErrInvalidMagic
	}
	if buf[2] != ProtocolVersion {
		return pkt, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, buf[2])
	}
	if buf[3] != PacketTypeKnock {
		return pkt, fmt.Errorf("%w: 0x%02x", ErrInvalidPacketType, buf[3])
	}

	clientID := binary.BigEndian.Uint32(buf[4:8])
	if clientID == 0 {
		return pkt, ErrInvalidClientID
	}

	var attemptID AttemptID
	copy(attemptID[:], buf[8:24])
	if attemptID.IsZero() {
		return pkt, ErrInvalidAttemptID
	}

	seqIdx := buf[24]
	if int(seqIdx) >= MaxKnockLength {
		return pkt, fmt.Errorf("%w: %d", ErrInvalidSequenceIndex, seqIdx)
	}

	pkt.Version = buf[2]
	pkt.ClientID = clientID
	pkt.AttemptID = attemptID
	pkt.SequenceIndex = seqIdx
	return pkt, nil
}

// MarshalProof serializes a ProofPacket into a fixed 56-byte Big Endian buffer.
func MarshalProof(pkt ProofPacket) ([ProofPacketSize]byte, error) {
	var out [ProofPacketSize]byte

	if pkt.Version == 0 {
		pkt.Version = ProtocolVersion
	}
	if pkt.Version != ProtocolVersion {
		return out, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, pkt.Version)
	}
	if pkt.ClientID == 0 {
		return out, ErrInvalidClientID
	}
	if pkt.AttemptID.IsZero() {
		return out, ErrInvalidAttemptID
	}

	out[0] = MagicByte0
	out[1] = MagicByte1
	out[2] = pkt.Version
	out[3] = PacketTypeProof
	binary.BigEndian.PutUint32(out[4:8], pkt.ClientID)
	copy(out[8:24], pkt.AttemptID[:])
	copy(out[24:56], pkt.HMACTag[:])

	return out, nil
}

// ParseProof validates and parses a raw UDP payload as a 56-byte ProofPacket.
func ParseProof(buf []byte) (ProofPacket, error) {
	var pkt ProofPacket

	if len(buf) != ProofPacketSize {
		return pkt, fmt.Errorf("%w: expected %d, got %d", ErrInvalidPacketLength, ProofPacketSize, len(buf))
	}
	if buf[0] != MagicByte0 || buf[1] != MagicByte1 {
		return pkt, ErrInvalidMagic
	}
	if buf[2] != ProtocolVersion {
		return pkt, fmt.Errorf("%w: 0x%02x", ErrUnsupportedVersion, buf[2])
	}
	if buf[3] != PacketTypeProof {
		return pkt, fmt.Errorf("%w: 0x%02x", ErrInvalidPacketType, buf[3])
	}

	clientID := binary.BigEndian.Uint32(buf[4:8])
	if clientID == 0 {
		return pkt, ErrInvalidClientID
	}

	var attemptID AttemptID
	copy(attemptID[:], buf[8:24])
	if attemptID.IsZero() {
		return pkt, ErrInvalidAttemptID
	}

	pkt.Version = buf[2]
	pkt.ClientID = clientID
	pkt.AttemptID = attemptID
	copy(pkt.HMACTag[:], buf[24:56])
	return pkt, nil
}

// BuildProofAuthenticatedHeader constructs the exact 24-byte signed prefix for Proof HMAC.
func BuildProofAuthenticatedHeader(clientID uint32, attemptID AttemptID) [HeaderSize]byte {
	var hdr [HeaderSize]byte
	hdr[0] = MagicByte0
	hdr[1] = MagicByte1
	hdr[2] = ProtocolVersion
	hdr[3] = PacketTypeProof
	binary.BigEndian.PutUint32(hdr[4:8], clientID)
	copy(hdr[8:24], attemptID[:])
	return hdr
}
