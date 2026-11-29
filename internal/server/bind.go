package server

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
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
	listener, err := net.Listen(network, fmt.Sprintf("%s:0", host))
	if err != nil {
		return nil, err
	}
	if !s.trackBindListener(listener) {
		return nil, net.ErrClosed
	}
	return listener, nil
}

// acceptBind принимает соединение для запроса BIND.
//
// Соединение принимается только от стороны, указанной в запросе: адрес и
// порт сверяются, если клиент их сообщил. Соединения от посторонних
// отбрасываются, а ожидание продолжается до истечения таймаута: посторонний
// не должен срывать легитимное подключение.
func (s *Server) acceptBind(listener net.Listener, expected bindExpectationSet, client netip.Addr) (net.Conn, error) {
	for {
		peer, err := listener.Accept()
		if err != nil {
			return nil, err
		}
		if !expected.matches(peer) {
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

// matches сообщает, соответствует ли подключение ожидаемой стороне.
//
// Адрес и порт проверяются независимо: неуказанный адрес не отменяет
// проверку порта, а неуказанный порт не отменяет проверку адреса.
func (e bindExpectationSet) matches(peer net.Conn) bool {
	addr, ok := peer.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return false
	}
	// Адрес приводится к каноническому виду: IPv4-mapped адрес IPv6 и
	// обычный IPv4-адрес обозначают один и тот же источник.
	ip = ip.Unmap()

	// Проверка адреса: если адреса заданы, источник должен входить в их
	// список. Пустой список означает, что адрес не задан.
	if len(e.addrs) > 0 {
		found := false
		for _, want := range e.addrs {
			if want.Unmap() == ip {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Проверка порта: выполняется независимо от проверки адреса.
	if e.port != 0 && uint16(addr.Port) != e.port {
		return false
	}
	return true
}

// String возвращает описание ожидаемого участника.
func (e bindExpectationSet) String() string {
	parts := make([]string, 0, len(e.addrs))
	for _, addr := range e.addrs {
		parts = append(parts, addr.String())
	}
	addresses := "any"
	if len(parts) > 0 {
		addresses = strings.Join(parts, ",")
	}
	return net.JoinHostPort(addresses, strconv.Itoa(int(e.port)))
}

// bindExpectation возвращает ожидаемого участника запроса BIND.
//
// Для запроса с адресом участником является этот адрес. Для запроса с
// именем узла участником может быть любой из разрешённых адресов имени,
// поэтому возвращается весь набор.
//
// Неопределённый адрес (0.0.0.0 или ::) означает, что клиент источник не
// указал: подходит любой адрес, но порт, если он задан, проверяется
// отдельно.
func bindExpectation(plan targetPlan) bindExpectationSet {
	set := bindExpectationSet{port: plan.port}
	for _, addr := range plan.addrs {
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			// Неопределённый адрес не ограничивает источник.
			continue
		}
		set.addrs = append(set.addrs, addr)
	}
	return set
}

// bindExpectationSet — ожидаемые участники запроса BIND.
type bindExpectationSet struct {
	// addrs — допустимые адреса участника. Пустой список означает, что
	// адрес не задан и подходит любой источник.
	addrs []netip.Addr
	// port — порт участника. Ноль означает, что порт не задан.
	port uint16
}

// bindDeadline задаёт предельное время ожидания подключения.
func bindDeadline(listener net.Listener, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(timeout))
}
