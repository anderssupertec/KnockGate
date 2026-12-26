package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"unsafe"

	"github.com/anderssupertec/KnockGate/pkg/protocol"
)

// rawKGEvent mirrors the exact C struct kg_event layout to verify compile-time ABI alignment.
type rawKGEvent struct {
	TimestampNS uint64
	Ifindex     uint32
	SrcPort     uint16
	DstPort     uint16
	IPFamily    uint8
	PayloadLen  uint8
	Reserved    [6]uint8
	SrcIP       [16]uint8
	DstIP       [16]uint8
	Payload     [56]uint8
}

func TestKGEventABILayout(t *testing.T) {
	var ev rawKGEvent

	if got := unsafe.Sizeof(ev); got != KGEventSize {
		t.Fatalf("rawKGEvent size mismatch: got %d, want %d", got, KGEventSize)
	}
	if got := unsafe.Offsetof(ev.TimestampNS); got != offsetTimestampNS {
		t.Fatalf("TimestampNS offset: got %d, want %d", got, offsetTimestampNS)
	}
	if got := unsafe.Offsetof(ev.Ifindex); got != offsetIfindex {
		t.Fatalf("Ifindex offset: got %d, want %d", got, offsetIfindex)
	}
	if got := unsafe.Offsetof(ev.SrcPort); got != offsetSrcPort {
		t.Fatalf("SrcPort offset: got %d, want %d", got, offsetSrcPort)
	}
	if got := unsafe.Offsetof(ev.DstPort); got != offsetDstPort {
		t.Fatalf("DstPort offset: got %d, want %d", got, offsetDstPort)
	}
	if got := unsafe.Offsetof(ev.IPFamily); got != offsetIPFamily {
		t.Fatalf("IPFamily offset: got %d, want %d", got, offsetIPFamily)
	}
	if got := unsafe.Offsetof(ev.PayloadLen); got != offsetPayloadLen {
		t.Fatalf("PayloadLen offset: got %d, want %d", got, offsetPayloadLen)
	}
	if got := unsafe.Offsetof(ev.Reserved); got != offsetReserved {
		t.Fatalf("Reserved offset: got %d, want %d", got, offsetReserved)
	}
	if got := unsafe.Offsetof(ev.SrcIP); got != offsetSrcIP {
		t.Fatalf("SrcIP offset: got %d, want %d", got, offsetSrcIP)
	}
	if got := unsafe.Offsetof(ev.DstIP); got != offsetDstIP {
		t.Fatalf("DstIP offset: got %d, want %d", got, offsetDstIP)
	}
	if got := unsafe.Offsetof(ev.Payload); got != offsetPayload {
		t.Fatalf("Payload offset: got %d, want %d", got, offsetPayload)
	}
}

func TestDecodeKGEventIPv4IPv6AndMappedIPv6RoundTrip(t *testing.T) {
	// 1. IPv4 Knock packet (25 bytes payload).
	v4Pkt := CapturedPacket{
		TimestampNS: 123456789012345,
		IngressIf:   2,
		SrcIP:       netip.MustParseAddr("198.51.100.42"),
		DstIP:       netip.MustParseAddr("203.0.113.10"),
		SrcPort:     51234,
		DstPort:     44123,
		PayloadLen:  protocol.KnockPacketSize,
		Source:      CaptureSourceXDPRingBuf,
	}
	v4Pkt.Payload[0] = 'K'
	v4Pkt.Payload[1] = 'G'
	v4Pkt.Payload[2] = 0x01
	v4Pkt.Payload[3] = 0x01

	rawV4, err := EncodeKGEvent(v4Pkt)
	if err != nil {
		t.Fatalf("EncodeKGEvent IPv4 failed: %v", err)
	}
	decodedV4, err := DecodeKGEvent(rawV4[:])
	if err != nil {
		t.Fatalf("DecodeKGEvent IPv4 failed: %v", err)
	}
	if decodedV4 != v4Pkt {
		t.Fatalf("IPv4 round-trip mismatch:\ngot:  %+v\nwant: %+v", decodedV4, v4Pkt)
	}
	if len(decodedV4.PayloadBytes()) != protocol.KnockPacketSize {
		t.Fatalf("unexpected PayloadBytes len: got %d, want %d", len(decodedV4.PayloadBytes()), protocol.KnockPacketSize)
	}

	// 2. Native IPv6 Proof packet (56 bytes payload).
	v6Pkt := CapturedPacket{
		TimestampNS: 987654321098765,
		IngressIf:   3,
		SrcIP:       netip.MustParseAddr("2001:db8:1::10"),
		DstIP:       netip.MustParseAddr("2001:db8:2::20"),
		SrcPort:     60001,
		DstPort:     54466,
		PayloadLen:  protocol.ProofPacketSize,
		Source:      CaptureSourceXDPRingBuf,
	}
	for i := range v6Pkt.Payload {
		v6Pkt.Payload[i] = byte(i + 1)
	}

	rawV6, err := EncodeKGEvent(v6Pkt)
	if err != nil {
		t.Fatalf("EncodeKGEvent IPv6 failed: %v", err)
	}
	decodedV6, err := DecodeKGEvent(rawV6[:])
	if err != nil {
		t.Fatalf("DecodeKGEvent IPv6 failed: %v", err)
	}
	if decodedV6 != v6Pkt {
		t.Fatalf("IPv6 round-trip mismatch:\ngot:  %+v\nwant: %+v", decodedV6, v6Pkt)
	}

	// 3. IPv4-mapped IPv6 addresses must preserve their 16-byte IPv6 family representation.
	mappedPkt := CapturedPacket{
		TimestampNS: 555555,
		IngressIf:   4,
		SrcIP:       netip.MustParseAddr("::ffff:192.0.2.1"),
		DstIP:       netip.MustParseAddr("::ffff:192.0.2.2"),
		SrcPort:     40000,
		DstPort:     40001,
		PayloadLen:  protocol.KnockPacketSize,
		Source:      CaptureSourceXDPRingBuf,
	}
	rawMapped, err := EncodeKGEvent(mappedPkt)
	if err != nil {
		t.Fatalf("EncodeKGEvent IPv4-mapped IPv6 failed: %v", err)
	}
	if rawMapped[offsetIPFamily] != ipFamilyV6 {
		t.Fatalf("expected ip_family 6 for mapped IPv6, got %d", rawMapped[offsetIPFamily])
	}
	decodedMapped, err := DecodeKGEvent(rawMapped[:])
	if err != nil {
		t.Fatalf("DecodeKGEvent IPv4-mapped IPv6 failed: %v", err)
	}
	if !decodedMapped.SrcIP.Is6() || !decodedMapped.SrcIP.Is4In6() {
		t.Fatalf("expected decoded SrcIP to remain IPv4-mapped IPv6, got %v", decodedMapped.SrcIP)
	}
	if decodedMapped != mappedPkt {
		t.Fatalf("IPv4-mapped IPv6 round-trip mismatch:\ngot:  %+v\nwant: %+v", decodedMapped, mappedPkt)
	}
}
func TestEncodeAndDecodeValidationErrors(t *testing.T) {
	base := CapturedPacket{
		TimestampNS: 1000,
		IngressIf:   1,
		SrcIP:       netip.MustParseAddr("192.0.2.1"),
		DstIP:       netip.MustParseAddr("192.0.2.2"),
		SrcPort:     12345,
		DstPort:     23456,
		PayloadLen:  protocol.KnockPacketSize,
		Source:      CaptureSourceXDPRingBuf,
	}

	// Encode validation checks:
	// A. Invalid CaptureSource.
	badSrc := base
	badSrc.Source = 99
	if _, err := EncodeKGEvent(badSrc); !errors.Is(err, ErrInvalidCaptureSource) {
		t.Fatalf("expected ErrInvalidCaptureSource, got %v", err)
	}

	// B. Non-zero trailing byte in Payload beyond PayloadLen.
	dirtyPayload := base
	dirtyPayload.Payload[protocol.KnockPacketSize] = 0xAA
	if _, err := EncodeKGEvent(dirtyPayload); !errors.Is(err, ErrNonZeroTrailingBytes) {
		t.Fatalf("expected ErrNonZeroTrailingBytes on dirty input payload, got %v", err)
	}

	// C. Mismatched SrcIP and DstIP families.
	mismatchFam := base
	mismatchFam.DstIP = netip.MustParseAddr("2001:db8::1")
	if _, err := EncodeKGEvent(mismatchFam); !errors.Is(err, ErrInvalidIPFamily) {
		t.Fatalf("expected ErrInvalidIPFamily on mixed v4/v6, got %v", err)
	}

	// D. Unspecified IPv6 (::).
	unspecV6 := base
	unspecV6.SrcIP = netip.MustParseAddr("::")
	unspecV6.DstIP = netip.MustParseAddr("2001:db8::1")
	if _, err := EncodeKGEvent(unspecV6); !errors.Is(err, ErrInvalidIPAddress) {
		t.Fatalf("expected ErrInvalidIPAddress on IPv6 unspecified, got %v", err)
	}

	validRaw, err := EncodeKGEvent(base)
	if err != nil {
		t.Fatalf("EncodeKGEvent failed: %v", err)
	}

	// Decode validation checks:
	if _, err := DecodeKGEvent(validRaw[:111]); !errors.Is(err, ErrInvalidABIEventSize) {
		t.Fatalf("expected ErrInvalidABIEventSize, got %v", err)
	}

	badReserved := validRaw
	badReserved[offsetReserved+2] = 0x01
	if _, err := DecodeKGEvent(badReserved[:]); !errors.Is(err, ErrNonZeroReservedBytes) {
		t.Fatalf("expected ErrNonZeroReservedBytes, got %v", err)
	}

	badIf := validRaw
	binary.NativeEndian.PutUint32(badIf[offsetIfindex:offsetIfindex+4], 0)
	if _, err := DecodeKGEvent(badIf[:]); !errors.Is(err, ErrInvalidIngressIfindex) {
		t.Fatalf("expected ErrInvalidIngressIfindex, got %v", err)
	}

	badPort := validRaw
	binary.NativeEndian.PutUint16(badPort[offsetDstPort:offsetDstPort+2], 0)
	if _, err := DecodeKGEvent(badPort[:]); !errors.Is(err, ErrInvalidPort) {
		t.Fatalf("expected ErrInvalidPort, got %v", err)
	}

	badLen := validRaw
	badLen[offsetPayloadLen] = 32
	if _, err := DecodeKGEvent(badLen[:]); !errors.Is(err, ErrInvalidABIPayloadLen) {
		t.Fatalf("expected ErrInvalidABIPayloadLen, got %v", err)
	}

	badTrailPayload := validRaw
	badTrailPayload[offsetPayload+protocol.KnockPacketSize] = 0xFF
	if _, err := DecodeKGEvent(badTrailPayload[:]); !errors.Is(err, ErrNonZeroTrailingBytes) {
		t.Fatalf("expected ErrNonZeroTrailingBytes on payload tail, got %v", err)
	}

	badTrailIP := validRaw
	badTrailIP[offsetSrcIP+15] = 0x01
	if _, err := DecodeKGEvent(badTrailIP[:]); !errors.Is(err, ErrNonZeroTrailingBytes) {
		t.Fatalf("expected ErrNonZeroTrailingBytes on IPv4 tail, got %v", err)
	}

	badFamily := validRaw
	badFamily[offsetIPFamily] = 99
	if _, err := DecodeKGEvent(badFamily[:]); !errors.Is(err, ErrInvalidIPFamily) {
		t.Fatalf("expected ErrInvalidIPFamily, got %v", err)
	}

	unspecIP := validRaw
	for i := 0; i < 4; i++ {
		unspecIP[offsetSrcIP+i] = 0
	}
	if _, err := DecodeKGEvent(unspecIP[:]); !errors.Is(err, ErrInvalidIPAddress) {
		t.Fatalf("expected ErrInvalidIPAddress, got %v", err)
	}
}

func TestBoundedPacketQueueConcurrencyAndLifecycle(t *testing.T) {
	// Zero-value queue must not panic on Close or Enqueue.
	var zeroQ BoundedPacketQueue
	zeroQ.Close()
	if zeroQ.Enqueue(CapturedPacket{}) {
		t.Fatal("expected zero-value Enqueue to return false")
	}

	stats := &AtomicStats{}
	q := NewBoundedPacketQueue(2, stats)

	pkt := CapturedPacket{TimestampNS: 1, IngressIf: 1}

	if !q.Enqueue(pkt) {
		t.Fatal("expected 1st enqueue to succeed")
	}
	if !q.Enqueue(pkt) {
		t.Fatal("expected 2nd enqueue to succeed")
	}
	if q.Enqueue(pkt) {
		t.Fatal("expected 3rd enqueue to drop when queue is full")
	}

	snap := stats.Snapshot()
	if snap.QueueEnqueued != 2 || snap.UserspaceQueueDrops != 1 {
		t.Fatalf("unexpected stats after backpressure: %+v", snap)
	}

	// Concurrent producers + consumer + parallel Close calls must not race or panic.
	var prodWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		prodWG.Add(1)
		go func() {
			defer prodWG.Done()
			for i := 0; i < 200; i++ {
				q.Enqueue(pkt)
			}
		}()
	}

	var consWG sync.WaitGroup
	consWG.Add(1)
	go func() {
		defer consWG.Done()
		for range q.Channel() {
		}
	}()

	var closeWG sync.WaitGroup
	for c := 0; c < 4; c++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			q.Close()
		}()
	}

	closeWG.Wait()
	prodWG.Wait()
	consWG.Wait()

	if q.Enqueue(pkt) {
		t.Fatal("expected enqueue after Close to return false")
	}
}

func FuzzDecodeKGEvent(f *testing.F) {
	base := CapturedPacket{
		TimestampNS: 42,
		IngressIf:   1,
		SrcIP:       netip.MustParseAddr("192.0.2.10"),
		DstIP:       netip.MustParseAddr("192.0.2.20"),
		SrcPort:     1234,
		DstPort:     5678,
		PayloadLen:  protocol.KnockPacketSize,
		Source:      CaptureSourceXDPRingBuf,
	}
	if seed, err := EncodeKGEvent(base); err == nil {
		f.Add(seed[:])
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := DecodeKGEvent(data)
		if err != nil {
			return
		}
		if pkt.IngressIf == 0 || pkt.SrcPort == 0 || pkt.DstPort == 0 {
			t.Fatalf("decoded invalid zero port/ifindex: %+v", pkt)
		}
		if pkt.PayloadLen != protocol.KnockPacketSize && pkt.PayloadLen != protocol.ProofPacketSize {
			t.Fatalf("decoded invalid PayloadLen: %d", pkt.PayloadLen)
		}
	})
}
