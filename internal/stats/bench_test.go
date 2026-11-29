package stats

import "testing"

// BenchmarkUDPPacketGlobal измеряет старый путь с выбором сегмента на пакет.
func BenchmarkUDPPacketGlobal(b *testing.B) {
	s := New()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.UDPPacket()
		}
	})
}

// BenchmarkUDPPacketBound измеряет постоянный сегмент одной ассоциации.
func BenchmarkUDPPacketBound(b *testing.B) {
	s := New()
	b.RunParallel(func(pb *testing.PB) {
		counter := s.NewUDPCounter()
		for pb.Next() {
			counter.UDPPacket()
		}
	})
}

// BenchmarkSessionBound измеряет учёт байт закреплённым счётчиком сессии.
func BenchmarkSessionBound(b *testing.B) {
	s := New()
	b.RunParallel(func(pb *testing.PB) {
		counter := s.NewSessionCounter()
		for pb.Next() {
			counter.AddIn(1024)
			counter.AddOut(1024)
		}
	})
}

// BenchmarkSessionGlobal измеряет старый путь с выбором сегмента на событие.
func BenchmarkSessionGlobal(b *testing.B) {
	s := New()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.AddIn(1024)
			s.AddOut(1024)
		}
	})
}
