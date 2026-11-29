package relay

import (
	"golang.org/x/sys/unix"
)

// kernelActivitySupported сообщает, доступен ли системный счётчик активности.
const kernelActivitySupported = true

// Activity возвращает число переданных байтов соединения.
//
// Счётчики берутся из ядра: при передаче через splice(2) данные не проходят
// через буферы процесса, поэтому иначе заметить передачу невозможно.
//
// Возвращает false, если счётчики недоступны.
func (w *wrapTCPConn) Activity() (uint64, bool) {
	raw, err := w.TCPConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var total uint64
	var known bool
	_ = raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		total = info.Bytes_acked + info.Bytes_received
		known = true
	})
	if !known {
		return 0, false
	}
	return total, true
}
