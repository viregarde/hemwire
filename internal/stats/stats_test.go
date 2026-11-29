package stats

import (
	"sync"
	"testing"
	"unsafe"
)

func TestCounters(t *testing.T) {
	s := New()
	s.Connection()
	s.Session()
	s.SessionStart()
	s.AddIn(100)
	s.AddOut(200)
	s.AuthFailure()
	s.RuleBlock()
	s.UDPPacket()

	c := s.Snapshot()
	if c.Connections != 1 {
		t.Errorf("Connections = %d, want 1", c.Connections)
	}
	if c.Sessions != 1 {
		t.Errorf("Sessions = %d, want 1", c.Sessions)
	}
	if c.Active != 1 {
		t.Errorf("Active = %d, want 1", c.Active)
	}
	if c.BytesIn != 100 {
		t.Errorf("BytesIn = %d, want 100", c.BytesIn)
	}
	if c.BytesOut != 200 {
		t.Errorf("BytesOut = %d, want 200", c.BytesOut)
	}
	if c.AuthFailures != 1 {
		t.Errorf("AuthFailures = %d, want 1", c.AuthFailures)
	}
	if c.RuleBlocks != 1 {
		t.Errorf("RuleBlocks = %d, want 1", c.RuleBlocks)
	}
	if c.UDPPackets != 1 {
		t.Errorf("UDPPackets = %d, want 1", c.UDPPackets)
	}
}

func TestSessionEnd(t *testing.T) {
	s := New()
	s.SessionStart()
	s.SessionStart()
	s.SessionEnd()
	if got := s.Snapshot().Active; got != 1 {
		t.Errorf("Active = %d, want 1", got)
	}
}

// TestSessionCounterShard проверяет, что начало и окончание сессии изменяют
// один сегмент: счётчик активных сегмента не уходит в минус.
func TestSessionCounterShard(t *testing.T) {
	s := New()
	const sessions = 1000
	for i := 0; i < sessions; i++ {
		sc := s.NewSessionCounter()
		sc.Session()
		sc.Start()
		sc.AddIn(10)
		sc.AddOut(20)
		sc.End()
	}
	c := s.Snapshot()
	if c.Active != 0 {
		t.Fatalf("Active = %d, want 0", c.Active)
	}
	if c.Sessions != sessions {
		t.Fatalf("Sessions = %d, want %d", c.Sessions, sessions)
	}
	for i, sh := range s.shards {
		if got := sh.active.Load(); got != 0 {
			t.Fatalf("shard %d active = %d, want 0: Start and End must hit the same shard", i, got)
		}
	}
}

// TestShardAlignment проверяет, что сегменты выровнены по строке кэша и
// имеют размер, кратный 64 байтам.
func TestShardAlignment(t *testing.T) {
	s := New()
	if size := unsafe.Sizeof(shard{}); size%64 != 0 {
		t.Fatalf("shard size = %d, want a multiple of 64", size)
	}
	for i, sh := range s.shards {
		if addr := uintptr(unsafe.Pointer(sh)); addr%64 != 0 {
			t.Fatalf("shard %d address %x is not 64-byte aligned", i, addr)
		}
	}
}

func TestConcurrentCounters(t *testing.T) {
	s := New()
	const goroutines = 16
	const iterations = 1000

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				s.Session()
				s.AddIn(1)
				s.AddOut(1)
				s.SessionStart()
				s.SessionEnd()
			}
		}()
	}
	wg.Wait()

	c := s.Snapshot()
	if want := uint64(goroutines * iterations); c.Sessions != want {
		t.Errorf("Sessions = %d, want %d", c.Sessions, want)
	}
	if want := uint64(goroutines * iterations); c.BytesIn != want {
		t.Errorf("BytesIn = %d, want %d", c.BytesIn, want)
	}
	if c.Active != 0 {
		t.Errorf("Active = %d, want 0", c.Active)
	}
}
func TestBoundUDPCounter(t *testing.T) {
	s := New()
	counter := s.NewUDPCounter()
	const goroutines = 16
	const iterations = 1000
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				counter.UDPPacket()
				counter.RuleBlock()
			}
		}()
	}
	wg.Wait()
	if got := s.Snapshot().UDPPackets; got != goroutines*iterations {
		t.Fatalf("UDPPackets = %d, want %d", got, goroutines*iterations)
	}
	if got := s.Snapshot().RuleBlocks; got != goroutines*iterations {
		t.Fatalf("RuleBlocks = %d, want %d", got, goroutines*iterations)
	}
}
