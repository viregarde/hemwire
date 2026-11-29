package server

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"hemwire/internal/config"
)

// listenBind создаёт прослушивающий сокет для запроса BIND.
//
// Сервер слушает на своём локальном адресе и на свободном порту: адрес и
// порт из запроса задают сторону, которая должна подключиться, а не адрес
// прослушивания. Номер выбранного порта сообщается клиенту в ответе.
func (s *Server) listenBind(conn net.Conn) (net.Listener, error) {
	local := conn.LocalAddr().(*net.TCPAddr)
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		return nil, err
	}
	if !s.trackBindListener(listener) {
		return nil, net.ErrClosed
	}
	return listener, nil
}

// acceptBindPhase отделяет срок ожидания участника от срока записи второго
// ответа. Нулевой таймаут согласования не ограничивает запись ответа.
func (s *Server) acceptBindPhase(conn net.Conn, listener net.Listener, expected bindExpectationSet, info requestInfo, state *runtimeConfig, rule *config.Rule) (net.Conn, []byte, error) {
	_ = conn.SetDeadline(time.Time{})
	bindDeadline(listener, connectTimeout(rule, state.cfg))
	// Чтение управляющего канала прерывает Accept при EOF. Ранние данные
	// сохраняем до передачи участнику, но не накапливаем без ограничения.
	type readResult struct {
		data []byte
		err  error
	}
	finished := make(chan readResult, 1)
	go func() {
		var data []byte
		var buf [4096]byte
		for {
			n, err := conn.Read(buf[:])
			if len(data)+n > 65535 {
				err = errors.New("too much pending BIND data")
			} else {
				data = append(data, buf[:n]...)
			}
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					err = nil
				} else {
					_ = listener.Close()
				}
				finished <- readResult{data, err}
				return
			}
		}
	}()
	peer, err := s.acceptBind(listener, expected, info, state.rules, rule)
	s.closeTrackedListener(listener)
	_ = conn.SetReadDeadline(time.Now())
	r := <-finished
	_ = conn.SetReadDeadline(time.Time{})
	if timeout := state.cfg.Timeout.NegotiateDuration(); timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	if r.err != nil {
		if peer != nil {
			peer.Close()
		}
		return nil, nil, r.err
	}
	return peer, r.data, err
}

// acceptBind принимает соединение для запроса BIND.
//
// Соединение принимается только от стороны, указанной в запросе: адрес и
// порт сверяются, если клиент их сообщил. Соединения от посторонних
// отбрасываются, а ожидание продолжается до истечения таймаута: посторонний
// не должен срывать легитимное подключение.
func (s *Server) acceptBind(listener net.Listener, expected bindExpectationSet, info requestInfo, rules *ruleSet, rule *config.Rule) (net.Conn, error) {
	for {
		peer, err := listener.Accept()
		if err != nil {
			return nil, err
		}
		endpoint := tcpAddrPort(peer.RemoteAddr())
		if !expected.matches(endpoint) || !rules.bindPeerAllowed(info, endpoint, rule) {
			s.logger.Warn("bind source mismatch",
				"client", info.Src.String(),
				"from", peer.RemoteAddr().String(),
				"expected", expected.String())
			peer.Close()
			continue
		}
		return peer, nil
	}
}

// bindPeerAllowed проверяет именно то правило, для которого уже проверены
// учётные данные и зарезервировано место до первого ответа BIND.
func (rs *ruleSet) bindPeerAllowed(info requestInfo, peer netip.AddrPort, rule *config.Rule) bool {
	info.DstPort = peer.Port()
	d := rs.matchSocksAddress(info, peer.Addr())
	return d.Allowed && d.Rule == rule
}

// matches сообщает, соответствует ли подключение ожидаемой стороне.
//
// Адрес и порт проверяются независимо: неуказанный адрес не отменяет
// проверку порта, а неуказанный порт не отменяет проверку адреса.
func (e bindExpectationSet) matches(peer netip.AddrPort) bool {
	if !peer.IsValid() {
		return false
	}
	ip := peer.Addr()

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
	if e.port != 0 && peer.Port() != e.port {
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
		if addr.IsUnspecified() && plan.host == "" {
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
