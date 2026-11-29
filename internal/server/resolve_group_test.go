package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestResolveGroupDeduplicates проверяет, что одновременные вызовы одного
// имени выполняют один lookup и получают общий результат.
func TestResolveGroupDeduplicates(t *testing.T) {
	var g resolveGroup
	var calls atomic.Int64
	want := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	release := make(chan struct{})
	lookup := func(ctx context.Context) ([]netip.Addr, error) {
		calls.Add(1)
		<-release
		return want, nil
	}

	const n = 16
	var wg sync.WaitGroup
	var entered atomic.Int64
	results := make([][]netip.Addr, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			entered.Add(1)
			addrs, err := g.do(context.Background(), "example.test", lookup)
			if err != nil {
				t.Errorf("do: %v", err)
			}
			results[i] = addrs
		}(i)
	}
	// Даём всем горутинам присоединиться к общему вызову.
	deadline := time.Now().Add(2 * time.Second)
	for entered.Load() < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("lookup calls = %d, want 1", calls.Load())
	}
	for i, addrs := range results {
		if len(addrs) != 1 || addrs[0] != want[0] {
			t.Fatalf("result %d = %v, want %v", i, addrs, want)
		}
	}
	// После завершения кэш не сохраняется: следующий вызов разрешает заново.
	if _, err := g.do(context.Background(), "example.test", func(ctx context.Context) ([]netip.Addr, error) {
		return want, nil
	}); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

// TestResolveGroupWaiterCancel проверяет, что отмена ожидающего не отменяет
// общий вызов и не мешает остальным получить результат.
func TestResolveGroupWaiterCancel(t *testing.T) {
	var g resolveGroup
	release := make(chan struct{})
	lookup := func(ctx context.Context) ([]netip.Addr, error) {
		select {
		case <-release:
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	ownerDone := make(chan error, 1)
	go func() {
		_, err := g.do(context.Background(), "example.test", lookup)
		ownerDone <- err
	}()
	// Ждём регистрации вызова.
	for {
		g.mu.Lock()
		pending := len(g.calls)
		g.mu.Unlock()
		if pending == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		_, err := g.do(ctx, "example.test", lookup)
		waiterDone <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-waiterDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter error = %v, want context.Canceled", err)
	}
	close(release)
	if err := <-ownerDone; err != nil {
		t.Fatalf("owner error = %v, want nil: waiter cancel must not cancel the lookup", err)
	}
}
