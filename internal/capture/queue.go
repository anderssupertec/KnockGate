package capture

import (
	"sync"
)

// DefaultQueueCapacity is the bounded userspace channel capacity per PacketSource.
const DefaultQueueCapacity = 1024

// BoundedPacketQueue manages non-blocking event delivery and idempotent lifecycle shutdown.
// Must be constructed via NewBoundedPacketQueue.
type BoundedPacketQueue struct {
	ch        chan CapturedPacket
	stats     *AtomicStats
	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
}

// NewBoundedPacketQueue creates a bounded queue with the specified capacity (defaults to 1024 if <= 0).
func NewBoundedPacketQueue(capacity int, stats *AtomicStats) *BoundedPacketQueue {
	if capacity <= 0 {
		capacity = DefaultQueueCapacity
	}
	if stats == nil {
		stats = &AtomicStats{}
	}
	return &BoundedPacketQueue{
		ch:    make(chan CapturedPacket, capacity),
		stats: stats,
	}
}

// Enqueue attempts a non-blocking push of pkt into the channel.
// Returns true if enqueued (incrementing QueueEnqueued), or false if the queue is full,
// uninitialized, or closed (incrementing UserspaceQueueDrops).
func (q *BoundedPacketQueue) Enqueue(pkt CapturedPacket) bool {
	if q == nil || q.ch == nil {
		return false
	}

	q.mu.RLock()
	defer q.mu.RUnlock()

	if q.closed {
		if q.stats != nil {
			q.stats.UserspaceQueueDrops.Add(1)
		}
		return false
	}

	select {
	case q.ch <- pkt:
		if q.stats != nil {
			q.stats.QueueEnqueued.Add(1)
		}
		return true
	default:
		if q.stats != nil {
			q.stats.UserspaceQueueDrops.Add(1)
		}
		return false
	}
}

// Channel returns the read-only packet stream for Admission Engine consumers.
func (q *BoundedPacketQueue) Channel() <-chan CapturedPacket {
	if q == nil {
		return nil
	}
	return q.ch
}

// Close is idempotent, safe on zero-value queues, prevents any future Enqueue calls from
// panicking on a closed channel, and closes the underlying channel exactly once.
func (q *BoundedPacketQueue) Close() {
	if q == nil {
		return
	}
	q.closeOnce.Do(func() {
		q.mu.Lock()
		q.closed = true
		if q.ch != nil {
			close(q.ch)
		}
		q.mu.Unlock()
	})
}
