package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
	"hemwire/internal/stats"
)

// errUDPDenied — назначение пакета запрещено правилами.
var (
	errUDPDenied           = errors.New("the destination is not allowed by the ruleset")
	errUDPDestinationLimit = errors.New("the udp destination limit is reached")
	errUDPResolvedLimit    = errors.New("the udp domain pin limit is reached")
)

// udpManager управляет UDP-ассоциациями сервера.
//
// Ассоциации хранятся в общей таблице под RW-блокировкой. Сокеты назначений
// дополнительно ограничены общим атомарным бюджетом.
type udpManager struct {
	server *Server

	mu           sync.RWMutex
	associations map[*udpAssociation]struct{}
	closed       bool

	// activeSockets и socketLimit реализуют общий бюджет сокетов назначений.
	activeSockets atomic.Int64
	socketLimit   atomic.Int64
}

// newUDPManager создаёт управляющий объект UDP-ассоциаций.
func newUDPManager(s *Server) *udpManager {
	return &udpManager{
		server:       s,
		associations: make(map[*udpAssociation]struct{}),
	}
}

// acquireSocket резервирует место в общем бюджете сокетов назначений.
func (m *udpManager) acquireSocket() bool {
	return acquireLimited(&m.activeSockets, m.socketLimit.Load())
}

// releaseSocket возвращает место в общем бюджете сокетов назначений.
func (m *udpManager) releaseSocket() {
	m.activeSockets.Add(-1)
}

// create создаёт новую UDP-ассоциацию для клиента.
func (m *udpManager) create(conn net.Conn, remote netip.Addr, remotePort uint16, expected netip.AddrPort, method, user string, rule *config.Rule, cfg *config.Config) (*udpAssociation, error) {
	// Сокет, в который клиент отправляет свои пакеты.
	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{0, 0, 0, 0}, Port: 0})
	if err != nil {
		return nil, err
	}

	// Сокет перенаправления доступен по адресу управляющего соединения;
	// клиенту нужен маршрутизируемый адрес, а не wildcard.
	relayAddr := netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(clientConn.LocalAddr().(*net.UDPAddr).Port))
	if local, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(local.IP); ok {
			relayAddr = netip.AddrPortFrom(ip.Unmap(), relayAddr.Port())
		}
	}

	assoc := &udpAssociation{
		manager:    m,
		clientConn: clientConn,
		clientAddr: netip.AddrPortFrom(remote, remotePort),
		relayAddr:  relayAddr,
		expected:   expected,
		frag:       newUDPReassembler(),
		method:     method,
		user:       user,
		rule:       rule,
		conn:       conn,
		counter:    m.server.counters.NewUDPCounter(),
		done:       make(chan struct{}),
		sockets:    make(map[netip.AddrPort]*udpSocket),
		resolved:   make(map[udpDestination]netip.AddrPort),
		// Ассоциация считается активной с момента создания: время
		// простоя отсчитывается от последнего обмена.
		lastActivity: time.Now(),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		clientConn.Close()
		return nil, errors.New("the server is shutting down")
	}
	m.associations[assoc] = struct{}{}
	m.mu.Unlock()

	assoc.start(conn, remote, remotePort, cfg)
	return assoc, nil
}

// remove удаляет ассоциацию из управляющего объекта.
func (m *udpManager) remove(assoc *udpAssociation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.associations, assoc)
}

// close останавливает все ассоциации.
func (m *udpManager) close() {
	m.mu.Lock()
	m.closed = true
	assocs := make([]*udpAssociation, 0, len(m.associations))
	for assoc := range m.associations {
		assocs = append(assocs, assoc)
	}
	m.mu.Unlock()

	for _, assoc := range assocs {
		assoc.close()
	}
}

// udpSocket — сокет, перенаправляющий пакеты одного назначения.
//
// Сокет привязан к назначению, поэтому ответы принимаются только от него.
type udpSocket struct {
	conn *net.UDPConn
	// closeOnce гарантирует однократное освобождение глобального бюджета.
	closeOnce sync.Once
	// dst — назначение, к которому подключён сокет.
	dst netip.AddrPort
	// last — время последнего использования сокета.
	last time.Time
}

// udpAssociation — UDP-ассоциация клиента.
//
// Ассоциация хранит по одному сокету на каждое назначение, в которое
// клиент отправляет пакеты.
type udpAssociation struct {
	manager *udpManager
	// clientConn — сокет, в который клиент отправляет свои пакеты.
	clientConn *net.UDPConn
	// clientAddr — адрес, с которого клиент отправляет свои пакеты.
	clientAddr netip.AddrPort
	// relayAddr — адрес сокета, в который клиент отправляет свои пакеты.
	relayAddr netip.AddrPort
	// expected — адрес и порт, с которых клиент объявил отправлять пакеты.
	// Нулевой адрес означает, что клиент источник не указал.
	expected netip.AddrPort
	// srcAddr — источник пакетов, зафиксированный по первому пакету.
	// Нулевой адрес означает, что источник ещё не определён.
	srcAddr netip.AddrPort
	// frag — сборщик фрагментированных датаграмм.
	frag *udpReassembler
	// resolved принадлежит единственному циклу чтения клиентских пакетов.
	// Привязки сохраняются до конца ассоциации, независимо от жизни сокета.
	resolved map[udpDestination]netip.AddrPort
	// counter — закреплённый сегмент пакетных счётчиков ассоциации.
	counter *stats.UDPCounter
	// method — метод аутентификации сессии.
	method string
	// user — имя аутентифицированного пользователя сессии.
	user string
	// rule — правило, по которому создана ассоциация. Оно задаёт таймаут
	// простоя ассоциации.
	rule *config.Rule
	// conn — управляющее TCP-соединение клиента.
	//
	// Соединение закрывается при завершении ассоциации, чтобы клиент
	// узнал об окончании сессии: чтение из сокета возвращает ошибку.
	conn net.Conn

	mu sync.Mutex
	// sockets хранит сокеты назначений.
	sockets map[netip.AddrPort]*udpSocket
	// lastActivity — время последней допустимой активности ассоциации.
	//
	// Простой определяется по UDP-трафику, а не по дедлайну чтения
	// управляющего соединения: обмен пакетами не должен прерываться.
	lastActivity time.Time

	closed bool
	done   chan struct{}
}

// touch обновляет время последней активности ассоциации.
//
// Функция вызывается только для разрешённого трафика: посторонние,
// повреждённые и запрещённые пакеты не должны продлевать сессию.
func (a *udpAssociation) touch() {
	a.mu.Lock()
	a.lastActivity = time.Now()
	a.mu.Unlock()
}

// activitySince возвращает время последней допустимой активности.
func (a *udpAssociation) activitySince() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastActivity
}

// clientEndpoint возвращает адрес, в который клиент должен отправлять
// свои пакеты.
func (a *udpAssociation) clientEndpoint() netip.AddrPort {
	return a.relayAddr
}

// clientAddress возвращает адрес клиента.
//
// Адрес меняется при определении источника пакетов, поэтому он читается
// под блокировкой.
func (a *udpAssociation) clientAddress() netip.AddrPort {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.clientAddr
}

// acceptSource сообщает, можно ли принять пакет с указанного источника.
//
// Клиент указывает в запросе UDP ASSOCIATE адрес и порт, с которых он будет
// отправлять пакеты. Пакеты с других адресов отбрасываются. Если клиент
// источник не указал, адрес и порт запоминаются по первому пакету и далее
// не меняются.
func (a *udpAssociation) acceptSource(from netip.AddrPort) bool {
	a.mu.Lock()
	expected := a.expected
	srcAddr := a.srcAddr
	a.mu.Unlock()

	// Адреса приводятся к каноническому виду: IPv4-mapped адрес IPv6 и
	// обычный IPv4-адрес обозначают один и тот же источник.
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())

	if expected.Addr().IsValid() && !expected.Addr().IsUnspecified() {
		// Порт сверяется, только если клиент его указал.
		if expected.Addr().Unmap() != from.Addr() {
			a.rejectSource(from, expected)
			return false
		}
		if expected.Port() != 0 && expected.Port() != from.Port() {
			a.rejectSource(from, expected)
			return false
		}
		// Ответы отправляются на заявленный клиентом адрес.
		a.setSource(expected)
		return true
	}

	// Источник не указан: он определяется первым пакетом и далее не
	// меняется, чтобы ответы не уходили постороннему адресу.
	if srcAddr.Addr().IsValid() && !srcAddr.Addr().IsUnspecified() {
		if srcAddr != from {
			a.rejectSource(from, srcAddr)
			return false
		}
		return true
	}
	a.setSource(from)
	return true
}

// setSource фиксирует источник пакетов и адрес для ответов.
func (a *udpAssociation) setSource(addr netip.AddrPort) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.srcAddr = addr
	a.clientAddr = addr
}

// rejectSource записывает отказ в приёме пакета с чужого источника.
func (a *udpAssociation) rejectSource(from, expected netip.AddrPort) {
	a.manager.server.logger.Warn("udp source mismatch",
		"client", a.clientAddress().Addr().String(),
		"from", from.String(),
		"expected", expected.String())
}

// start запускает перенаправление ассоциации.
func (a *udpAssociation) start(conn net.Conn, remote netip.Addr, remotePort uint16, cfg *config.Config) {
	go a.readFromClient(remote, remotePort, cfg)
	go a.expire(cfg)
}

// readFromClient перенаправляет пакеты клиента к их назначению.
func (a *udpAssociation) readFromClient(remote netip.Addr, remotePort uint16, cfg *config.Config) {
	defer a.close()

	buf := make([]byte, 65535)
	for {
		n, from, err := a.clientConn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		// Клиент может использовать только адрес, для которого создана
		// ассоциация.
		src, _ := netip.AddrFromSlice(from.IP)
		src = src.Unmap()
		if !src.IsUnspecified() && src != remote {
			continue
		}

		// Ответы отправляются на адрес, с которого пришли пакеты: клиент
		// использует собственный порт для UDP-обмена.
		fromAddr := netip.AddrPortFrom(src, uint16(from.Port))
		if !a.acceptSource(fromAddr) {
			continue
		}

		request, err := socks.ParseUDPRequest(buf[:n])
		if err != nil {
			a.manager.server.logger.Debug("malformed udp request", "from", from.String(), "error", err.Error())
			continue
		}

		// Фрагментированная датаграмма не создаёт socket и не выполняет DNS,
		// пока не собрана целиком. Домен входит в ключ сборки.
		destination := udpDestinationOf(request)
		payload, err := a.frag.add(destination, request.Frag, request.Data)
		if err != nil {
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("discarded udp fragment", "to", request.Host(), "error", err.Error())
			}
			continue
		}
		if payload == nil {
			// Датаграмма ещё не собрана.
			continue
		}

		socket, err := a.socketFor(destination, cfg)
		if err != nil {
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("failed to create the udp socket", "error", err.Error())
			}
			continue
		}

		a.counter.UDPPacket()
		if a.manager.server.logger.Enabled(logging.LevelDebug) {
			a.manager.server.logger.Debug("udp packet", "from", from.String(), "to", request.Host(), "bytes", len(payload))
		}
		// Пакет разрешён и передан назначению: сессия остаётся активной.
		a.touch()
		// Заголовок запроса не пересылается: назначение ожидает чистую
		// полезную нагрузку.
		if _, err := socket.write(payload); err != nil {
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("failed to send the udp packet", "error", err.Error())
			}
			a.removeSocket(socket)
		}
	}
}

// resolveUDPDestination возвращает адрес назначения и нормализованный домен.
// Результат разрешения домена кэшируется на время ассоциации: единый
// read-loop не выполняет повторный DNS для каждой датаграммы.
func (a *udpAssociation) resolveUDPDestination(destination udpDestination, cfg *config.Config) (netip.AddrPort, string, error) {
	if !destination.isDomain {
		return destination.addr, "", nil
	}
	if destination.domain == "" {
		return netip.AddrPort{}, "", errors.New("empty host name")
	}

	if dst, ok := a.resolved[destination]; ok {
		return dst, destination.domain, nil
	}
	if limit := cfg.UDPMaxResolved; limit > 0 && len(a.resolved) >= limit {
		return netip.AddrPort{}, "", errUDPResolvedLimit
	}

	server := a.manager.server
	ctx, cancel := server.resolveContext(cfg)
	resolved, err := server.resolveUDPAddr(ctx, destination.domain, destination.addr.Port())
	cancel()
	if err != nil {
		return netip.AddrPort{}, "", err
	}

	return resolved, destination.domain, nil
}

// socketFor возвращает сокет назначения, создавая его при необходимости.
//
// Назначение каждого пакета проверяется по правилам socks: правило,
// запрещающее доступ к некоторым адресам, действует и на трафик внутри
// ассоциации. Проверка выполняется для каждого пакета, чтобы новые правила
// применялись к уже открытым ассоциациям.
func (a *udpAssociation) socketFor(destination udpDestination, cfg *config.Config) (*udpSocket, error) {
	dst, domain, err := a.resolveUDPDestination(destination, cfg)
	if err != nil {
		return nil, err
	}

	if !a.allowed(dst, domain) {
		return nil, errUDPDenied
	}
	socket, err := a.destinationSocket(dst, cfg)
	if err == nil && destination.isDomain {
		a.resolved[destination] = dst
	}
	return socket, err
}

func (a *udpAssociation) destinationSocket(dst netip.AddrPort, cfg *config.Config) (*udpSocket, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, errors.New("the association is closed")
	}
	if existing, ok := a.sockets[dst]; ok {
		existing.last = time.Now()
		a.mu.Unlock()
		return existing, nil
	}
	if limit := cfg.UDPMaxDestinations; limit > 0 && len(a.sockets) >= limit {
		a.mu.Unlock()
		return nil, errUDPDestinationLimit
	}
	a.mu.Unlock()

	if !a.manager.acquireSocket() {
		return nil, errUDPDestinationLimit
	}

	// Сокет создаётся вне блокировки, чтобы пакеты других назначений не
	// задерживались.
	network := "udp6"
	if dst.Addr().Is4() {
		network = "udp4"
	}
	var conn *net.UDPConn
	var err error
	if cfg.UDPConnectDst {
		conn, err = net.DialUDP(network, nil, net.UDPAddrFromAddrPort(dst))
	} else {
		conn, err = net.ListenUDP(network, nil)
	}
	if err != nil {
		a.manager.releaseSocket()
		return nil, err
	}
	socket := &udpSocket{conn: conn, dst: dst, last: time.Now()}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		a.closeSocket(socket)
		return nil, errors.New("the association is closed")
	}
	// За это время сокет могла создать другая горутина.
	if existing, ok := a.sockets[dst]; ok {
		a.mu.Unlock()
		a.closeSocket(socket)
		return existing, nil
	}
	if limit := cfg.UDPMaxDestinations; limit > 0 && len(a.sockets) >= limit {
		a.mu.Unlock()
		a.closeSocket(socket)
		return nil, errUDPDestinationLimit
	}
	a.sockets[dst] = socket
	a.mu.Unlock()

	go a.readFromTarget(socket)
	return socket, nil
}

// allowed сообщает, разрешают ли правила socks трафик к назначению.
func (a *udpAssociation) allowed(dst netip.AddrPort, domain string) bool {
	clientAddr := a.clientAddress()
	info := requestInfo{
		Src:           clientAddr.Addr().Unmap(),
		SrcPort:       clientAddr.Port(),
		Dst:           dst.Addr().Unmap(),
		DstPort:       dst.Port(),
		Host:          domain,
		Command:       config.CmdUDPReply,
		Protocol:      config.ProtoUDP,
		ProxyProtocol: config.SocksV5,
		Method:        a.method,
		User:          a.user,
	}
	decision := a.manager.server.state.Load().rules.matchSocks(info)
	if !decision.Allowed {
		a.counter.RuleBlock()
		a.manager.server.logger.Warn("udp packet blocked",
			"client", clientAddr.Addr().String(),
			"target", dst.String(),
			"rule", ruleDescription(decision.Rule))
	}
	return decision.Allowed
}

func (s *udpSocket) write(payload []byte) (int, error) {
	if s.conn.RemoteAddr() != nil {
		return s.conn.Write(payload)
	}
	return s.conn.WriteToUDPAddrPort(payload, s.dst)
}

// readFromTarget перенаправляет только ответы ожидаемого назначения.
func (a *udpAssociation) readFromTarget(socket *udpSocket) {
	buf := make([]byte, 65535)
	for {
		n, from, err := socket.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			a.removeSocket(socket)
			return
		}
		if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != socket.dst {
			continue
		}
		// Время последнего использования обновляется под блокировкой:
		// его читает горутина, удаляющая неиспользуемые сокеты.
		a.mu.Lock()
		socket.last = time.Now()
		a.lastActivity = socket.last
		a.mu.Unlock()

		// Ответ содержит адрес назначения и отправляется клиенту.
		reply := socks.BuildUDPRequest(socket.dst, buf[:n])
		clientUDP := net.UDPAddrFromAddrPort(a.clientAddress())
		if _, err := a.clientConn.WriteToUDP(reply, clientUDP); err != nil {
			a.removeSocket(socket)
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("failed to send the udp reply", "to", clientUDP.String(), "error", err.Error())
			}
			return
		}
		if a.manager.server.logger.Enabled(logging.LevelDebug) {
			a.manager.server.logger.Debug("udp reply", "to", clientUDP.String(), "bytes", len(reply))
		}
		a.counter.UDPPacket()
	}
}

// closeSocket закрывает сокет и однократно освобождает его глобальное место.
func (a *udpAssociation) closeSocket(socket *udpSocket) {
	socket.closeOnce.Do(func() {
		_ = socket.conn.Close()
		a.manager.releaseSocket()
	})
}

// removeSocket удаляет именно указанный сокет назначения.
// Если на том же адресе уже создана замена, старая read-goroutine не может
// случайно удалить и закрыть новый сокет.
func (a *udpAssociation) removeSocket(socket *udpSocket) {
	a.mu.Lock()
	current, ok := a.sockets[socket.dst]
	if ok && current == socket {
		delete(a.sockets, socket.dst)
	} else {
		ok = false
	}
	a.mu.Unlock()
	if ok {
		a.closeSocket(socket)
	}
}

// expire закрывает сокеты назначений и саму ассоциацию по простою.
//
// Таймаут простоя задаёт правило ассоциации, а при его отсутствии — общий
// параметр timeouts.io_udp.
//
// Простой определяется по активности UDP-трафика: разрешённые пакеты
// клиента и ответы назначения продлевают сессию. Управляющее TCP-соединение
// используется только как признак завершения сессии клиентом.
func (a *udpAssociation) expire(cfg *config.Config) {
	idle := ioTimeout(a.rule, cfg, true)
	// Фрагменты очищаются не реже udpFragTimeout независимо от idle.
	interval := udpFragTimeout
	if idle > 0 && idle/2 < interval {
		interval = idle / 2
	}
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
			// Фрагменты, для которых истекло время ожидания, отбрасываются.
			a.frag.cleanup()
			if idle <= 0 {
				continue
			}

			cutoff := time.Now().Add(-idle)
			a.mu.Lock()
			var expired []*udpSocket
			for dst, socket := range a.sockets {
				if socket.last.Before(cutoff) {
					expired = append(expired, socket)
					delete(a.sockets, dst)
				}
			}
			a.mu.Unlock()
			for _, socket := range expired {
				a.closeSocket(socket)
			}

			// Ассоциация без активности завершается: клиент узнаёт об
			// этом по закрытию управляющего соединения.
			if a.activitySince().Before(cutoff) {
				a.manager.server.logger.Debug("udp association expired", "idle", idle.String())
				a.close()
				return
			}
		}
	}
}

// close завершает ассоциацию.
func (a *udpAssociation) close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	sockets := make([]*udpSocket, 0, len(a.sockets))
	for _, socket := range a.sockets {
		sockets = append(sockets, socket)
	}
	a.sockets = make(map[netip.AddrPort]*udpSocket)
	close(a.done)
	a.mu.Unlock()

	for _, socket := range sockets {
		a.closeSocket(socket)
	}
	a.clientConn.Close()
	// Управляющее соединение закрывается вместе с ассоциацией: клиент
	// узнаёт об окончании сессии, а ожидание чтения в обработчике
	// прерывается.
	if a.conn != nil {
		a.conn.Close()
	}
	a.manager.remove(a)
}

// resolveUDPAddr разрешает имя узла в адрес с портом.
//
// Адреса IPv4 предпочтительнее: связность IPv6 встречается реже, а сокет
// UDP не устанавливает соединение, поэтому недоступность адреса заранее не
// определить и перебор невозможен.
func (s *Server) resolveUDPAddr(ctx context.Context, host string, port uint16) (netip.AddrPort, error) {
	addrs, err := s.resolveHost(ctx, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, addr := range addrs {
		if addr.Is4() {
			return netip.AddrPortFrom(addr, port), nil
		}
	}
	return netip.AddrPortFrom(addrs[0], port), nil
}
