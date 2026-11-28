package server

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

// listenBind создаёт прослушивающий сокет для запроса BIND.
//
// Сервер слушает на своём локальном адресе и на свободном порту: адрес и
// порт из запроса задают сторону, которая должна подключиться, а не адрес
// прослушивания. Номер выбранного порта сообщается клиенту в ответе.
func (s *Server) listenBind(conn net.Conn) (net.Listener, error) {
	network := "tcp4"
	host := "0.0.0.0"
	if local, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(local.IP); ok && ip.Unmap().Is6() {
			network = "tcp6"
			host = "::"
		}
	}
	return net.Listen(network, fmt.Sprintf("%s:0", host))
}

// acceptBind принимает соединение для запроса BIND.
//
// Соединение принимается только от стороны, указанной в запросе: адрес и
// порт сверяются, если клиент их сообщил. Соединения от посторонних
// отбрасываются, а ожидание продолжается до истечения таймаута: посторонний
// не должен срывать легитимное подключение.
func (s *Server) acceptBind(listener net.Listener, expected netip.AddrPort, client netip.Addr) (net.Conn, error) {
	for {
		peer, err := listener.Accept()
		if err != nil {
			return nil, err
		}
		if !bindSourceMatches(peer, expected) {
			s.logger.Warn("bind source mismatch",
				"client", client.String(),
				"from", peer.RemoteAddr().String(),
				"expected", expected.String())
			peer.Close()
			continue
		}
		return peer, nil
	}
}

// bindSourceMatches сообщает, соответствует ли подключение ожидаемой
// стороне.
//
// Пустой ожидаемый адрес означает, что клиент источник не указал: тогда
// принимается первое подключение.
func bindSourceMatches(peer net.Conn, expected netip.AddrPort) bool {
	if !expected.Addr().IsValid() || expected.Addr().IsUnspecified() {
		return true
	}
	addr, ok := peer.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	if ip != expected.Addr() {
		return false
	}
	// Порт сверяется, только если клиент его указал.
	if expected.Port() != 0 && uint16(addr.Port) != expected.Port() {
		return false
	}
	return true
}

// bindDeadline задаёт предельное время ожидания подключения.
func bindDeadline(listener net.Listener, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(timeout))
}
