package relay

import (
	"golang.org/x/sys/unix"
)

// kernelActivitySupported сообщает, доступен ли системный счётчик активности.
const kernelActivitySupported = true

// Activity возвращает счётчики передачи соединения.
//
// Счётчики берутся из ядра: при передаче через splice(2) данные не проходят
// через буферы процесса, поэтому иначе заметить передачу невозможно.
//
// Возвращает false, если счётчики недоступны.
func (w *wrapTCPConn) Activity() (KernelCounters, bool) {
	raw, err := w.TCPConn.SyscallConn()
	if err != nil {
		return KernelCounters{}, false
	}
	var counters KernelCounters
	var known bool
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		counters.Received = info.Bytes_received
		counters.Acked = info.Bytes_acked
		known = true
	})
	if !known {
		return KernelCounters{}, false
	}
	return counters, true
}
