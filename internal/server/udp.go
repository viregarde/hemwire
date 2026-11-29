package server

import (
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
		resolving:  make(map[udpDestination]struct{}),
	}
	// Ассоциация считается активной с момента создания: время простоя
	// отсчитывается от последнего обмена.
	assoc.lastActivity.Store(time.Now().UnixNano())
	initialAddr := assoc.clientAddr
	assoc.replyAddr.Store(&initialAddr)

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
	// last — время последнего использования сокета в наносекундах Unix.
	// Атомарная отметка обновляется без блокировки на пути каждого пакета.
	last atomic.Int64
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
	// replyAddr — адрес клиента для ответов, публикуемый после фиксации
	// источника. Циклы чтения ответов читают его без блокировки.
	replyAddr atomic.Pointer[netip.AddrPort]
	// sourceWarned отмечает, что предупреждение о чужом источнике уже
	// записано: повторные отказы не пишут журнал на уровне Warn.
	sourceWarned atomic.Bool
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
	// resolving хранит выполняющиеся разрешения доменов ассоциации.
	// Разрешение идёт в отдельной горутине и не задерживает чтение пакетов.
	resolving map[udpDestination]struct{}
	// lastActivity — время последней допустимой активности ассоциации
	// в наносекундах Unix. Атомарная отметка не требует блокировки на
	// пути каждого пакета.
	//
	// Простой определяется по UDP-трафику, а не по дедлайну чтения
	// управляющего соединения: обмен пакетами не должен прерываться.
	lastActivity atomic.Int64

	closed bool
	done   chan struct{}
}

// touch обновляет время последней активности ассоциации.
//
// Функция вызывается только для разрешённого трафика: посторонние,
// повреждённые и запрещённые пакеты не должны продлевать сессию.
func (a *udpAssociation) touch() {
	a.lastActivity.Store(time.Now().UnixNano())
}

// activitySince возвращает время последней допустимой активности.
func (a *udpAssociation) activitySince() time.Time {
	return time.Unix(0, a.lastActivity.Load())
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

// allowsSource сообщает, можно ли принять пакет с указанного источника.
//
// Клиент указывает в запросе UDP ASSOCIATE адрес и порт, с которых он будет
// отправлять пакеты. Пакеты с других адресов отбрасываются. Если клиент
// источник не указал, адрес и порт запоминаются по первому пакету и далее
// не меняются.
func (a *udpAssociation) allowsSource(from netip.AddrPort) bool {
	a.mu.Lock()
	expected := a.expected
	srcAddr := a.srcAddr
	a.mu.Unlock()

	// Адреса приводятся к каноническому виду: IPv4-mapped адрес IPv6 и
	// обычный IPv4-адрес обозначают один и тот же источник.
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())

	ip := expected.Addr().Unmap()
	if (ip.IsValid() && !ip.IsUnspecified() && ip != from.Addr()) ||
		(expected.Port() != 0 && expected.Port() != from.Port()) {
		a.rejectSource(from, expected)
		return false
	}

	// После первого принятого пакета известны обе части адреса.
	if srcAddr.Addr().IsValid() && !srcAddr.Addr().IsUnspecified() {
		if srcAddr != from {
			a.rejectSource(from, srcAddr)
			return false
		}
		return true
	}
	return true
}

// setSource фиксирует источник пакетов и адрес для ответов.
//
// Источник фиксируется один раз: повторные пакеты того же источника не
// захватывают блокировку и не публикуют адрес заново.
func (a *udpAssociation) setSource(addr netip.AddrPort) {
	if current := a.replyAddr.Load(); current != nil && *current == addr {
		return
	}
	a.mu.Lock()
	if a.srcAddr != addr {
		a.srcAddr = addr
		a.clientAddr = addr
		published := addr
		a.replyAddr.Store(&published)
	}
	a.mu.Unlock()
}

// responseAddr возвращает адрес клиента для ответов без блокировки.
func (a *udpAssociation) responseAddr() netip.AddrPort {
	if addr := a.replyAddr.Load(); addr != nil {
		return *addr
	}
	return a.clientAddress()
}

// rejectSource записывает отказ в приёме пакета с чужого источника.
//
// Предупреждение записывается один раз на ассоциацию: посторонний хост не
// должен флудом чужих пакетов заставлять сервер синхронно писать журнал.
// Повторные отказы учитываются счётчиком и видны на уровне отладки.
func (a *udpAssociation) rejectSource(from, expected netip.AddrPort) {
	if a.counter != nil {
		a.counter.RuleBlock()
	}
	logger := a.manager.server.logger
	if !a.sourceWarned.CompareAndSwap(false, true) {
		if logger.Enabled(logging.LevelDebug) {
			logger.Debug("udp source mismatch",
				"client", a.responseAddr().Addr().String(),
				"from", from.String(),
				"expected", expected.String())
		}
		return
	}
	logger.Warn("udp source mismatch",
		"client", a.responseAddr().Addr().String(),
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

		request, err := socks.ParseUDPRequest(buf[:n])
		if err != nil {
			a.manager.server.logger.Debug("malformed udp request", "from", from.String(), "error", err.Error())
			continue
		}

		if !a.allowsSource(fromAddr) {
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
		a.setSource(fromAddr)
		if payload == nil {
			// Датаграмма ещё не собрана.
			continue
		}

		socket, err := a.socketForRead(destination, cfg)
		if err != nil {
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("failed to create the udp socket", "error", err.Error())
			}
			continue
		}
		if socket == nil {
			// Домен ещё разрешается в отдельной горутине. Пакеты к нему
			// отбрасываются, а пакеты остальных назначений не задерживаются.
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

// udpMaxResolving — предел одновременных фоновых разрешений одной
// ассоциации. Он защищает от флуда пакетами с новыми доменами.
const udpMaxResolving = 8

// socketForRead возвращает сокет назначения для цикла чтения пакетов.
//
// Новое доменное назначение разрешается в отдельной горутине: единственный
// цикл чтения не должен ждать DNS, иначе пакеты ко всем остальным назначениям
// ассоциации задерживаются и теряются. Пока имя не разрешено, возвращается
// nil без ошибки, и пакет отбрасывается — UDP допускает потерю, клиент
// повторит отправку.
//
// Вызывается только из единственного цикла чтения клиентских пакетов.
func (a *udpAssociation) socketForRead(destination udpDestination, cfg *config.Config) (*udpSocket, error) {
	if !destination.isDomain {
		return a.socketForCandidates(destination, []netip.Addr{destination.addr.Addr()}, cfg)
	}
	a.mu.Lock()
	pinned, ok := a.resolved[destination]
	count := len(a.resolved)
	_, busy := a.resolving[destination]
	start := !ok && !busy && len(a.resolving) < udpMaxResolving &&
		(cfg.UDPMaxResolved <= 0 || count < cfg.UDPMaxResolved)
	if start {
		a.resolving[destination] = struct{}{}
	}
	a.mu.Unlock()

	if ok {
		return a.socketForCandidates(destination, []netip.Addr{pinned.Addr()}, cfg)
	}
	if cfg.UDPMaxResolved > 0 && count >= cfg.UDPMaxResolved {
		return nil, errUDPResolvedLimit
	}
	if start {
		go a.resolveDestination(destination, cfg)
	}
	return nil, nil
}

// resolveDestination разрешает домен и создаёт сокет назначения, не задерживая
// чтение пакетов. Правила оцениваются по снимку, действующему на момент
// завершения разрешения, как и для остальных пакетов.
func (a *udpAssociation) resolveDestination(destination udpDestination, cfg *config.Config) {
	server := a.manager.server
	ctx, cancel := server.resolveContext(cfg)
	ips, err := server.resolveHost(ctx, destination.domain)
	cancel()
	if err == nil {
		_, err = a.socketForCandidates(destination, orderAddrs(ips), cfg)
	}

	a.mu.Lock()
	delete(a.resolving, destination)
	closed := a.closed
	a.mu.Unlock()

	if err != nil && !closed && server.logger.Enabled(logging.LevelDebug) {
		server.logger.Debug("failed to resolve the udp destination", "domain", destination.domain, "error", err.Error())
	}
}

// socketFor выбирает разрешённый адрес до закрепления имени. При повторном
// запросе адрес не меняется, но проверяется текущим снимком правил.
// Разрешение имени выполняется синхронно; цикл чтения пакетов использует
// socketForRead, чтобы не ждать DNS.
func (a *udpAssociation) socketFor(destination udpDestination, cfg *config.Config) (*udpSocket, error) {
	server := a.manager.server
	var candidates []netip.Addr
	a.mu.Lock()
	pinned, hasPinned := a.resolved[destination]
	count := len(a.resolved)
	a.mu.Unlock()
	if !destination.isDomain {
		candidates = []netip.Addr{destination.addr.Addr()}
	} else if hasPinned {
		candidates = []netip.Addr{pinned.Addr()}
	} else {
		if cfg.UDPMaxResolved > 0 && count >= cfg.UDPMaxResolved {
			return nil, errUDPResolvedLimit
		}
		ctx, cancel := server.resolveContext(cfg)
		ips, err := server.resolveHost(ctx, destination.domain)
		cancel()
		if err != nil {
			return nil, err
		}
		candidates = orderAddrs(ips)
	}
	return a.socketForCandidates(destination, candidates, cfg)
}

// socketForCandidates проверяет адреса правилами и создаёт сокет первого
// разрешённого назначения. Закрепление домена защищено мьютексом: фоновое
// разрешение пишет его из отдельной горутины.
func (a *udpAssociation) socketForCandidates(destination udpDestination, candidates []netip.Addr, cfg *config.Config) (*udpSocket, error) {
	server := a.manager.server
	rules := server.state.Load().rules
	port := destination.addr.Port()
	client := a.clientAddress()
	info := requestInfo{Src: client.Addr().Unmap(), SrcPort: client.Port(), DstPort: port, Host: destination.domain,
		Command: config.CmdUDPReply, Protocol: config.ProtoUDP, ProxyProtocol: config.SocksV5, Method: a.method, User: a.user}
	d, ok := rules.selectAddress(info, targetPlan{addrs: candidates})
	if !ok {
		a.counter.RuleBlock()
		server.logger.Warn("udp packet blocked", "client", client.String(), "target", destination.addr.String(), "domain", destination.domain, "rule", ruleDescription(d.Rule))
		return nil, errUDPDenied
	}
	dst := netip.AddrPortFrom(d.address, port)
	socket, err := a.destinationSocket(dst, cfg)
	if err == nil && destination.isDomain {
		a.mu.Lock()
		if !a.closed && (cfg.UDPMaxResolved <= 0 || len(a.resolved) < cfg.UDPMaxResolved) {
			a.resolved[destination] = dst
		}
		a.mu.Unlock()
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
		existing.last.Store(time.Now().UnixNano())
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
	var local *net.UDPAddr
	var err error
	if len(cfg.External) > 0 && cfg.ExternalRotation != "same-same" {
		ip, err := externalAddress(a.manager.server.ctx, dst, cfg)
		if err != nil {
			a.manager.releaseSocket()
			return nil, err
		}
		local = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
	}
	if cfg.UDPConnectDst {
		conn, err = net.DialUDP(network, local, net.UDPAddrFromAddrPort(dst))
	} else {
		conn, err = net.ListenUDP(network, local)
	}
	if err != nil {
		a.manager.releaseSocket()
		return nil, err
	}
	socket := &udpSocket{conn: conn, dst: dst}
	socket.last.Store(time.Now().UnixNano())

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

func (s *udpSocket) write(payload []byte) (int, error) {
	if s.conn.RemoteAddr() != nil {
		return s.conn.Write(payload)
	}
	return s.conn.WriteToUDPAddrPort(payload, s.dst)
}

// readFromTarget перенаправляет только ответы ожидаемого назначения.
func (a *udpAssociation) readFromTarget(socket *udpSocket) {
	// Полезная нагрузка читается со смещением под наибольший заголовок:
	// заголовок ответа записывается перед ней без копирования данных.
	const headroom = 22
	buf := make([]byte, headroom+65535)
	headerLen := socks.UDPHeaderLen(socket.dst)
	offset := headroom - headerLen
	for {
		n, from, err := socket.conn.ReadFromUDPAddrPort(buf[headroom:])
		if err != nil {
			a.removeSocket(socket)
			return
		}
		if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != socket.dst {
			continue
		}
		// Отметки активности атомарны: их читает горутина, удаляющая
		// неиспользуемые сокеты, без блокировки на пути пакета.
		now := time.Now().UnixNano()
		socket.last.Store(now)
		a.lastActivity.Store(now)

		// Ответ содержит адрес назначения и отправляется клиенту:
		// заголовок пишется перед уже прочитанной нагрузкой.
		socks.PutUDPHeader(buf[offset:headroom], socket.dst)
		reply := buf[offset : headroom+n]
		clientAddr := a.responseAddr()
		if _, err := a.clientConn.WriteToUDPAddrPort(reply, clientAddr); err != nil {
			a.removeSocket(socket)
			if a.manager.server.logger.Enabled(logging.LevelDebug) {
				a.manager.server.logger.Debug("failed to send the udp reply", "to", clientAddr.String(), "error", err.Error())
			}
			return
		}
		if a.manager.server.logger.Enabled(logging.LevelDebug) {
			a.manager.server.logger.Debug("udp reply", "to", clientAddr.String(), "bytes", len(reply))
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

			cutoff := time.Now().Add(-idle).UnixNano()
			a.mu.Lock()
			var expired []*udpSocket
			for dst, socket := range a.sockets {
				if socket.last.Load() < cutoff {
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
			if a.lastActivity.Load() < cutoff {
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
	// Разрешения больше не нужны: их результаты отбрасываются по closed.
	a.resolving = make(map[udpDestination]struct{})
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
