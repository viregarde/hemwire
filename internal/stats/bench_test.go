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
