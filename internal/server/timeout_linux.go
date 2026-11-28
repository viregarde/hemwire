package server

import (
	"net"

	"golang.org/x/sys/unix"

	"hemwire/internal/config"
)

// applyTCPFinWait задаёт время состояния FIN-WAIT-2 для соединения.
//
// Параметр timeouts.tcp_fin_wait управляет таймером TCP_LINGER2: после
// закрытия соединения ядро держит его в состоянии FIN-WAIT-2 не дольше
// указанного времени. Нулевое значение оставляет настройку ядра.
//
// Ошибки игнорируются: параметр необязателен, и его применение не должно
// прерывать сессию.
func applyTCPFinWait(conn net.Conn, cfg *config.Config) {
	if cfg.Timeout.TCPFinWait <= 0 {
		return
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_LINGER2, cfg.Timeout.TCPFinWait)
	})
}
