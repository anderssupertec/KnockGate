package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/anderssupertec/KnockGate/pkg/protocol"
)

const (
	// KGEventSize is the exact normative binary size of struct kg_event in bytes.
	KGEventSize = 112

	// Byte offsets within struct kg_event (Section 4.1 of 05-capture-and-admission-spec.md).
	offsetTimestampNS = 0
	offsetIfindex     = 8
	offsetSrcPort     = 12
	offsetDstPort     = 14
	offsetIPFamily    = 16
	offsetPayloadLen  = 17
	offsetReserved    = 18
	offsetSrcIP       = 24
	offsetDstIP       = 40
	offsetPayload     = 56

	ipFamilyV4 uint8 = 4
	ipFamilyV6 uint8 = 6
)

var (
	ErrInvalidABIEventSize   = errors.New("capture: invalid kg_event ABI size")
	ErrNonZeroReservedBytes  = errors.New("capture: non-zero reserved padding in kg_event")
	ErrInvalidIPFamily       = errors.New("capture: unsupported ip_family in kg_event")
	ErrInvalidABIPayloadLen  = errors.New("capture: invalid payload_len in kg_event")
	ErrInvalidPort           = errors.New("capture: zero source or destination UDP port")
	ErrInvalidIPAddress      = errors.New("capture: invalid or unspecified IP address")
	ErrNonZeroTrailingBytes  = errors.New("capture: non-zero trailing padding bytes in kg_event")
	ErrInvalidIngressIfindex = errors.New("capture: zero ingress ifindex")
	ErrInvalidCaptureSource  = errors.New("capture: invalid capture source")
)

// DecodeKGEvent decodes a raw 112-byte kernel Ring Buffer record (struct kg_event)
// into a validated, normalized CapturedPacket while preserving the exact L3 address family.
func DecodeKGEvent(raw []byte) (CapturedPacket, error) {
	var pkt CapturedPacket

	if len(raw) != KGEventSize {
		return pkt, fmt.Errorf("%w: expected %d, got %d", ErrInvalidABIEventSize, KGEventSize, len(raw))
	}

	// Verify reserved[6] bytes at offset 18..24 are strictly zero.
	for i := offsetReserved; i < offsetSrcIP; i++ {
		if raw[i] != 0 {
			return pkt, fmt.Errorf("%w: byte at offset %d is 0x%02x", ErrNonZeroReservedBytes, i, raw[i])
		}
	}

	ifindex := binary.NativeEndian.Uint32(raw[offsetIfindex : offsetIfindex+4])
	if ifindex == 0 {
		return pkt, ErrInvalidIngressIfindex
	}

	srcPort := binary.NativeEndian.Uint16(raw[offsetSrcPort : offsetSrcPort+2])
	dstPort := binary.NativeEndian.Uint16(raw[offsetDstPort : offsetDstPort+2])
	if srcPort == 0 || dstPort == 0 {
		return pkt, ErrInvalidPort
	}

	payloadLen := raw[offsetPayloadLen]
	if payloadLen != protocol.KnockPacketSize && payloadLen != protocol.ProofPacketSize {
		return pkt, fmt.Errorf("%w: got %d", ErrInvalidABIPayloadLen, payloadLen)
	}

	// Verify unused trailing payload bytes (25..55 for Knock) are zero-padded.
	for i := offsetPayload + int(payloadLen); i < KGEventSize; i++ {
		if raw[i] != 0 {
			return pkt, fmt.Errorf("%w: payload pad byte at offset %d is 0x%02x", ErrNonZeroTrailingBytes, i, raw[i])
		}
	}

	ipFamily := raw[offsetIPFamily]
	srcIP, err := decodeABIAddr(ipFamily, raw[offsetSrcIP:offsetSrcIP+16], "src_ip")
	if err != nil {
		return pkt, err
	}
	dstIP, err := decodeABIAddr(ipFamily, raw[offsetDstIP:offsetDstIP+16], "dst_ip")
	if err != nil {
		return pkt, err
	}

	pkt.TimestampNS = binary.NativeEndian.Uint64(raw[offsetTimestampNS : offsetTimestampNS+8])
	pkt.IngressIf = ifindex
	pkt.SrcIP = srcIP
	pkt.DstIP = dstIP
	pkt.SrcPort = srcPort
	pkt.DstPort = dstPort
	pkt.PayloadLen = payloadLen
	copy(pkt.Payload[:], raw[offsetPayload:offsetPayload+MaxPayloadSize])
	pkt.Source = CaptureSourceXDPRingBuf

	return pkt, nil
}

func decodeABIAddr(family uint8, field []byte, name string) (netip.Addr, error) {
	switch family {
	case ipFamilyV4:
		// Bytes 4..15 must be zero-padded for IPv4.
		for i := 4; i < 16; i++ {
			if field[i] != 0 {
				return netip.Addr{}, fmt.Errorf("%w: %s IPv4 trailing byte[%d] = 0x%02x", ErrNonZeroTrailingBytes, name, i, field[i])
			}
		}
		var v4 [4]byte
		copy(v4[:], field[0:4])
		addr := netip.AddrFrom4(v4)
		if addr.IsUnspecified() {
			return netip.Addr{}, fmt.Errorf("%w: %s is unspecified", ErrInvalidIPAddress, name)
		}
		return addr, nil

	case ipFamilyV6:
		// Preserve full 16-byte IPv6 representation (do not Unmap IPv4-mapped IPv6 addresses)
		// so L3 family remains strictly consistent with ip_family == 6.
		var v6 [16]byte
		copy(v6[:], field[0:16])
		addr := netip.AddrFrom16(v6)
		if addr.IsUnspecified() {
			return netip.Addr{}, fmt.Errorf("%w: %s is unspecified", ErrInvalidIPAddress, name)
		}
		return addr, nil

	default:
		return netip.Addr{}, fmt.Errorf("%w: %d", ErrInvalidIPFamily, family)
	}
}

// EncodeKGEvent serializes a CapturedPacket into a 112-byte kernel ABI record.
// Primarily used for deterministic ABI testing and synthetic event injection.
func EncodeKGEvent(pkt CapturedPacket) ([KGEventSize]byte, error) {
	var out [KGEventSize]byte

	if !pkt.Source.IsValid() {
		return out, fmt.Errorf("%w: %d", ErrInvalidCaptureSource, pkt.Source)
	}
	if pkt.IngressIf == 0 {
		return out, ErrInvalidIngressIfindex
	}
	if pkt.SrcPort == 0 || pkt.DstPort == 0 {
		return out, ErrInvalidPort
	}
	if pkt.PayloadLen != protocol.KnockPacketSize && pkt.PayloadLen != protocol.ProofPacketSize {
		return out, fmt.Errorf("%w: got %d", ErrInvalidABIPayloadLen, pkt.PayloadLen)
	}
	// Reject non-zero trailing bytes beyond PayloadLen rather than silently dropping them.
	for i := int(pkt.PayloadLen); i < MaxPayloadSize; i++ {
		if pkt.Payload[i] != 0 {
			return out, fmt.Errorf("%w: input Payload[%d] = 0x%02x", ErrNonZeroTrailingBytes, i, pkt.Payload[i])
		}
	}
	if !pkt.SrcIP.IsValid() || pkt.SrcIP.IsUnspecified() || !pkt.DstIP.IsValid() || pkt.DstIP.IsUnspecified() {
		return out, ErrInvalidIPAddress
	}
	if pkt.SrcIP.Zone() != "" || pkt.DstIP.Zone() != "" {
		return out, fmt.Errorf("%w: IPv6 zone identifiers are not supported in ABI", ErrInvalidIPAddress)
	}
	if pkt.SrcIP.Is4() != pkt.DstIP.Is4() {
		return out, fmt.Errorf("%w: mismatched src/dst IP families", ErrInvalidIPFamily)
	}

	binary.NativeEndian.PutUint64(out[offsetTimestampNS:offsetTimestampNS+8], pkt.TimestampNS)
	binary.NativeEndian.PutUint32(out[offsetIfindex:offsetIfindex+4], pkt.IngressIf)
	binary.NativeEndian.PutUint16(out[offsetSrcPort:offsetSrcPort+2], pkt.SrcPort)
	binary.NativeEndian.PutUint16(out[offsetDstPort:offsetDstPort+2], pkt.DstPort)

	if pkt.SrcIP.Is4() {
		out[offsetIPFamily] = ipFamilyV4
		v4Src := pkt.SrcIP.As4()
		v4Dst := pkt.DstIP.As4()
		copy(out[offsetSrcIP:offsetSrcIP+4], v4Src[:])
		copy(out[offsetDstIP:offsetDstIP+4], v4Dst[:])
	} else {
		out[offsetIPFamily] = ipFamilyV6
		v6Src := pkt.SrcIP.As16()
		v6Dst := pkt.DstIP.As16()
		copy(out[offsetSrcIP:offsetSrcIP+16], v6Src[:])
		copy(out[offsetDstIP:offsetDstIP+16], v6Dst[:])
	}

	out[offsetPayloadLen] = pkt.PayloadLen
	copy(out[offsetPayload:offsetPayload+int(pkt.PayloadLen)], pkt.Payload[:pkt.PayloadLen])

	return out, nil
}
