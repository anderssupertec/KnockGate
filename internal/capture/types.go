package capture

import (
	"context"
	"net/netip"
	"sync/atomic"
)

// CaptureSource identifies the platform packet capture backend that produced an event.
type CaptureSource uint8

const (
	CaptureSourceXDPRingBuf CaptureSource = 1
	CaptureSourceLibpcap    CaptureSource = 2
	CaptureSourceWindows    CaptureSource = 3
)

// IsValid reports whether s is a defined CaptureSource value.
func (s CaptureSource) IsValid() bool {
	switch s {
	case CaptureSourceXDPRingBuf, CaptureSourceLibpcap, CaptureSourceWindows:
		return true
	default:
		return false
	}
}

// String returns a human-readable identifier for CaptureSource.
func (s CaptureSource) String() string {
	switch s {
	case CaptureSourceXDPRingBuf:
		return "xdp-ringbuf"
	case CaptureSourceLibpcap:
		return "libpcap"
	case CaptureSourceWindows:
		return "windows"
	default:
		return "unknown"
	}
}

// MaxPayloadSize is the fixed capacity of CapturedPacket.Payload (matching ProofPacketSize).
const MaxPayloadSize = 56

// CapturedPacket is the platform-agnostic normalized packet event consumed by Admission Engine.
// Note: A valid CapturedPacket guarantees ABI/framing integrity only; protocol header and
// cryptographic validation (Magic, Version, HMAC, sequence state) are performed by Admission Engine.
type CapturedPacket struct {
	TimestampNS uint64
	IngressIf   uint32

	SrcIP netip.Addr
	DstIP netip.Addr

	SrcPort uint16
	DstPort uint16

	PayloadLen uint8
	Payload    [MaxPayloadSize]byte

	Source CaptureSource
}

// PayloadBytes returns a slice referencing only the valid PayloadLen bytes of Payload.
func (p *CapturedPacket) PayloadBytes() []byte {
	if p.PayloadLen > MaxPayloadSize {
		return p.Payload[:MaxPayloadSize]
	}
	return p.Payload[:p.PayloadLen]
}

// CaptureStats holds telemetry counters across kernel/platform capture and userspace queueing.
// Note: PacketsDropped is an aggregate kernel/platform drop counter that overlaps with specific
// drop reasons (RingBufferDrops, UnknownClientDrops, RateLimitDrops) and MUST NOT be summed with them.
// Counter ownership contract:
//   - PacketsReceived: total events read from the kernel/platform capture stream by the backend reader.
//   - PacketsDropped: aggregate packets dropped in kernel/platform capture before userspace delivery.
//   - MalformedPackets: events rejected by the userspace ABI/framing decoder.
//   - RingBufferDrops: events dropped in kernel due to BPF Ring Buffer full condition.
//   - UnknownClientDrops: packets dropped in XDP due to unknown or zero ClientID.
//   - RateLimitDrops: packets dropped in XDP due to per-source LRU or per-CPU budget limits.
//   - QueueEnqueued: valid decoded events successfully pushed into the bounded userspace queue.
//   - UserspaceQueueDrops: valid decoded events dropped because the bounded userspace queue was full or closed.
type CaptureStats struct {
	PacketsReceived     uint64
	PacketsDropped      uint64
	MalformedPackets    uint64
	RingBufferDrops     uint64
	UnknownClientDrops  uint64
	RateLimitDrops      uint64
	QueueEnqueued       uint64
	UserspaceQueueDrops uint64
}

// AtomicStats provides lock-free atomic counters for capture backends and queues.
// An AtomicStats value MUST NOT be copied after first use.
type AtomicStats struct {
	PacketsReceived     atomic.Uint64
	PacketsDropped      atomic.Uint64
	MalformedPackets    atomic.Uint64
	RingBufferDrops     atomic.Uint64
	UnknownClientDrops  atomic.Uint64
	RateLimitDrops      atomic.Uint64
	QueueEnqueued       atomic.Uint64
	UserspaceQueueDrops atomic.Uint64
}

// Snapshot returns a race-free best-effort snapshot of all counters.
// Individual counters are loaded atomically but are not synchronized to a single global point in time.
func (s *AtomicStats) Snapshot() CaptureStats {
	return CaptureStats{
		PacketsReceived:     s.PacketsReceived.Load(),
		PacketsDropped:      s.PacketsDropped.Load(),
		MalformedPackets:    s.MalformedPackets.Load(),
		RingBufferDrops:     s.RingBufferDrops.Load(),
		UnknownClientDrops:  s.UnknownClientDrops.Load(),
		RateLimitDrops:      s.RateLimitDrops.Load(),
		QueueEnqueued:       s.QueueEnqueued.Load(),
		UserspaceQueueDrops: s.UserspaceQueueDrops.Load(),
	}
}

// PacketSource abstracts platform-specific packet capture backends.
// Lifecycle contract:
//   - Start may be called at most once per instance; subsequent calls must return an error.
//   - Close is idempotent and closes the Packets() channel only after reader goroutines exit.
type PacketSource interface {
	Start(ctx context.Context) error
	Packets() <-chan CapturedPacket
	Stats() CaptureStats
	Close() error
}
