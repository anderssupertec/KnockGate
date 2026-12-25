package session

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestConcurrentCreateAllowsOnlyOneSessionPerClient(t *testing.T) {
	const workers = 32

	manager := NewDefaultManager()
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	alreadyExists := 0
	unexpected := make([]error, 0)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start

			_, err := manager.Create(12345, fmt.Sprintf("connection-%d", index))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrSessionAlreadyExists):
				alreadyExists++
			default:
				unexpected = append(unexpected, err)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if len(unexpected) != 0 {
		t.Fatalf("unexpected Create errors: %v", unexpected)
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful Create, got %d", successes)
	}
	if alreadyExists != workers-1 {
		t.Fatalf("expected %d duplicate errors, got %d", workers-1, alreadyExists)
	}
	if manager.Count() != 1 {
		t.Fatalf("expected one session, got %d", manager.Count())
	}
}

func TestConcurrentCreateCannotShareControlConnection(t *testing.T) {
	const workers = 32

	manager := NewDefaultManager()
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	connectionUsed := 0
	unexpected := make([]error, 0)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start

			_, err := manager.Create(uint32(index+1), "shared-connection")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrControlConnectionUsed):
				connectionUsed++
			default:
				unexpected = append(unexpected, err)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if len(unexpected) != 0 {
		t.Fatalf("unexpected Create errors: %v", unexpected)
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful Create, got %d", successes)
	}
	if connectionUsed != workers-1 {
		t.Fatalf("expected %d connection-use errors, got %d", workers-1, connectionUsed)
	}
	if manager.Count() != 1 {
		t.Fatalf("expected one session, got %d", manager.Count())
	}
}

func TestConcurrentSessionOperationsAreRaceSafe(t *testing.T) {
	manager := NewDefaultManager()
	created, err := manager.Create(12345, "connection-1")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	const workers = 16
	const iterations = 100
	start := make(chan struct{})
	var wg sync.WaitGroup

	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start

			for i := 0; i < iterations; i++ {
				switch worker % 8 {
				case 0:
					_ = manager.Heartbeat(created.ID, "connection-1")
				case 1:
					_, _ = manager.Get(created.ID)
				case 2:
					_, _ = manager.GetByClientID(12345)
				case 3:
					_ = manager.Count()
				case 4:
					manager.Monitor(created.LastHeartbeatAt.Add(time.Second))
				case 5:
					_ = manager.Disconnect(created.ID, "connection-1")
				case 6:
					_ = manager.Revoke(12345)
				case 7:
					_, _ = manager.Reconnect(12345, "connection-2")
				}
			}
		}(worker)
	}

	close(start)
	wg.Wait()

	manager.mu.RLock()
	defer manager.mu.RUnlock()

	for connectionID, sessionID := range manager.connectionIndex {
		current, exists := manager.sessions[sessionID]
		if !exists || current == nil {
			t.Fatalf("connection index %q points to missing session %q", connectionID, sessionID)
		}
		if current.State != StateActive || current.ControlConnectionID != connectionID {
			t.Fatalf("connection index %q is inconsistent with session %q", connectionID, sessionID)
		}
	}

	for clientID, sessionID := range manager.deviceIndex {
		current, exists := manager.sessions[sessionID]
		if !exists || current == nil {
			t.Fatalf("device index %d points to missing session %q", clientID, sessionID)
		}
		if current.ClientID != clientID || (current.State != StateActive && current.State != StateDisconnected) {
			t.Fatalf("device index %d is inconsistent with session %q", clientID, sessionID)
		}
	}
}
