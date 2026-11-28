package stats

import (
	"sync"
	"testing"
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
