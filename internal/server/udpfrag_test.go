package server

import (
	"net/netip"
	"testing"
	"time"
)

// fragTarget — назначение, используемое в тестах сборки фрагментов.
var fragTarget = udpDestination{addr: netip.MustParseAddrPort("192.0.2.1:53")}

func TestUDPReassemblerSingle(t *testing.T) {
	r := newUDPReassembler()
	// Датаграмма без фрагментации пересылается сразу.
	payload, err := r.add(fragTarget, 0, []byte("hello"))
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if string(payload) != "hello" {
		t.Errorf("payload = %q, want hello", payload)
	}
	if r.pending() != 0 {
		t.Errorf("pending = %d, want 0", r.pending())
	}
}

func TestUDPReassemblerSequence(t *testing.T) {
	r := newUDPReassembler()

	// Первый фрагмент — датаграмма ещё не собрана.
	payload, err := r.add(fragTarget, 1, []byte("one "))
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if payload != nil {
		t.Errorf("payload = %q, want nil", payload)
	}

	// Второй фрагмент завершает последовательность.
	payload, err = r.add(fragTarget, 0x82, []byte("two"))
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if string(payload) != "one two" {
		t.Errorf("payload = %q, want %q", payload, "one two")
	}
	if r.pending() != 0 {
		t.Errorf("pending = %d, want 0", r.pending())
	}
}

func TestUDPReassemblerThreeFragments(t *testing.T) {
	r := newUDPReassembler()
	for _, part := range []struct {
		frag  byte
		data  string
		final bool
	}{
		{1, "a", false},
		{2, "b", false},
		{3, "c", true},
	} {
		frag := part.frag
		if part.final {
			frag |= 0x80
		}
		payload, err := r.add(fragTarget, frag, []byte(part.data))
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		if part.final {
			if string(payload) != "abc" {
				t.Errorf("payload = %q, want abc", payload)
			}
		} else if payload != nil {
			t.Errorf("payload = %q, want nil", payload)
		}
	}
}

func TestUDPReassemblerIncomplete(t *testing.T) {
	r := newUDPReassembler()
	// Последний фрагмент получен, но второй — нет.
	if _, err := r.add(fragTarget, 0x83, []byte("three")); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Фрагмент с меньшим номером переинициализирует очередь: прежняя
	// последовательность брошена.
	if _, err := r.add(fragTarget, 1, []byte("one")); err != nil {
		t.Fatalf("add: %v", err)
	}
	payload, err := r.add(fragTarget, 0x82, []byte("two"))
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	// Собрана новая последовательность, прежние данные в неё не попали.
	if string(payload) != "onetwo" {
		t.Errorf("payload = %q, want %q", payload, "onetwo")
	}
}

func TestUDPReassemblerTimeout(t *testing.T) {
	r := newUDPReassembler()
	now := time.Now()
	r.now = func() time.Time { return now }

	if _, err := r.add(fragTarget, 1, []byte("one")); err != nil {
		t.Fatalf("add: %v", err)
	}
	if r.pending() != 1 {
		t.Fatalf("pending = %d, want 1", r.pending())
	}

	// Время ожидания истекло: очередь отбрасывается.
	now = now.Add(udpFragTimeout + time.Second)
	r.cleanup()
	if r.pending() != 0 {
		t.Errorf("pending = %d, want 0", r.pending())
	}
}

func TestUDPReassemblerRejectsOversized(t *testing.T) {
	r := newUDPReassembler()
	big := make([]byte, udpFragMaxSize+1)
	if _, err := r.add(fragTarget, 1, big); err == nil {
		t.Error("expected an error for an oversized datagram")
	}
	if r.pending() != 0 {
		t.Errorf("pending = %d, want 0", r.pending())
	}
}

func TestUDPReassemblerRejectsDuplicate(t *testing.T) {
	r := newUDPReassembler()
	if _, err := r.add(fragTarget, 1, []byte("one")); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Повторный фрагмент с тем же номером отбрасывается.
	if _, err := r.add(fragTarget, 1, []byte("one")); err == nil {
		t.Error("expected an error for a duplicate fragment")
	}
}
func TestUDPReassemblerSeparatesDomains(t *testing.T) {
	r := newUDPReassembler()
	first := udpDestination{addr: netip.AddrPortFrom(netip.Addr{}, 53), domain: "first.example"}
	second := udpDestination{addr: netip.AddrPortFrom(netip.Addr{}, 53), domain: "second.example"}

	if _, err := r.add(first, 1, []byte("first")); err != nil {
		t.Fatalf("add first domain: %v", err)
	}
	payload, err := r.add(second, 0x81, []byte("second"))
	if err != nil {
		t.Fatalf("add second domain: %v", err)
	}
	if string(payload) != "second" {
		t.Fatalf("second payload = %q, want second", payload)
	}
	payload, err = r.add(first, 0x82, []byte(" done"))
	if err != nil {
		t.Fatalf("finish first domain: %v", err)
	}
	if string(payload) != "first done" {
		t.Fatalf("first payload = %q, want %q", payload, "first done")
	}
}
