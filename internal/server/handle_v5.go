package server

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/relay"
	"hemwire/internal/socks"
)

// handleV5 обслуживает клиента, говорящего на SOCKS5.
func (s *Server) handleV5(conn net.Conn, reader *bufio.Reader, remote netip.Addr, remotePort uint16, cfg *config.Config) {
	// Клиент предлагает поддерживаемые им методы аутентификации.
	offered, err := socks.ReadGreeting(reader)
	if err != nil {
		s.logger.Debug("failed to read the greeting", "client", remote.String(), "error", err.Error())
		return
	}

	method, err := selectMethod(offered, cfg.SocksAuth)
	if err != nil {
		_ = socks.WriteMethodSelection(conn, socks.AuthNoAcceptable)
		s.logger.Debug("no acceptable authentication method", "client", remote.String())
		return
	}

	var user string
	switch method {
	case "none":
		if err := socks.WriteMethodSelection(conn, socks.AuthNone); err != nil {
			return
		}
	case "username":
		if err := socks.WriteMethodSelection(conn, socks.AuthUsername); err != nil {
			return
		}
		name, password, err := socks.ReadUsernamePassword(reader)
		if err != nil {
			s.logger.Debug("failed to read the credentials", "client", remote.String(), "error", err.Error())
			return
		}
		user = normalizeUser(name)
		if err := s.authenticate(user, password, nil); err != nil {
			// Статус должен дойти до клиента до закрытия соединения.
			_ = socks.WriteUsernamePasswordStatus(conn, false)
			_ = socks.Flush(conn)
			s.counters.AuthFailure()
			s.logger.Info("authentication failed", "client", remote.String(), "user", user, "error", err.Error())
			return
		}
		if err := socks.WriteUsernamePasswordStatus(conn, true); err != nil {
			return
		}
		_ = socks.Flush(conn)
	}

	// Клиент отправляет запрос.
	req, err := socks.ReadRequest(reader)
	if err != nil {
		s.replyRequestError(conn, remote, err)
		return
	}

	// Правила решают, разрешён ли запрос.
	decision := s.evaluateRequest(req, remote, remotePort, method, user)
	if !decision.Allowed {
		s.counters.RuleBlock()
		s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(decision.Rule))
		_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
		return
	}

	// Пределы правила socks: число одновременных сессий и частоту их
	// установления. Правило резервирует место на время сессии.
	rules := s.rules.Load()
	if !rules.acquire(decision.Rule) {
		s.counters.RuleBlock()
		s.logger.Warn("request rejected by session limit", "client", remote.String(),
			"rule", ruleDescription(decision.Rule))
		_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
		return
	}
	defer rules.release(decision.Rule)

	switch req.Command {
	case socks.CmdConnect:
		s.handleConnect(conn, req, remote, decision.Rule, cfg)
	case socks.CmdBind:
		s.handleBind(conn, req, remote, decision.Rule, cfg)
	case socks.CmdUDPAssociate:
		s.handleUDPAssociate(conn, req, remote, remotePort, method, user, decision.Rule, cfg)
	default:
		_ = socks.WriteReply(conn, socks.RepCommandNotSupported, netip.AddrPort{})
	}
}

// replyRequestError отвечает клиенту кодом, соответствующим причине
// отказа в разборе запроса.
//
// Спецификация требует отвечать кодом 0x07 на неподдерживаемую команду и
// кодом 0x08 на неподдерживаемый тип адреса, после чего закрывать соединение.
func (s *Server) replyRequestError(conn net.Conn, remote netip.Addr, err error) {
	switch {
	case errors.Is(err, socks.ErrCommandNotSupported):
		_ = socks.WriteReply(conn, socks.RepCommandNotSupported, netip.AddrPort{})
	case errors.Is(err, socks.ErrAddressNotSupported):
		_ = socks.WriteReply(conn, socks.RepAddressNotSupported, netip.AddrPort{})
	}
	s.logger.Debug("failed to read the request", "client", remote.String(), "error", err.Error())
}

// evaluateRequest оценивает правила socks для запроса.
func (s *Server) evaluateRequest(req *socks.Request, remote netip.Addr, remotePort uint16, method, user string) decision {
	info := requestInfo{
		Src:           remote,
		SrcPort:       remotePort,
		Dst:           req.Target.Addr,
		DstPort:       req.Target.Port,
		Host:          req.Target.Domain,
		Command:       commandToConfig(req.Command),
		Protocol:      config.ProtoTCP,
		ProxyProtocol: config.SocksV5,
		Method:        method,
		User:          user,
	}
	if req.Command == socks.CmdUDPAssociate {
		info.Protocol = config.ProtoUDP
	}
	return s.rules.Load().matchSocks(info)
}

// commandToConfig переводит команду SOCKS в тип конфигурации.
func commandToConfig(cmd socks.Command) config.Command {
	switch cmd {
	case socks.CmdConnect:
		return config.CmdConnect
	case socks.CmdBind:
		return config.CmdBind
	case socks.CmdUDPAssociate:
		return config.CmdUDPAssociate
	default:
		return config.CmdConnect
	}
}

// handleConnect обслуживает запрос CONNECT.
func (s *Server) handleConnect(conn net.Conn, req *socks.Request, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer s.releaseSession()

	addresses, err := s.resolveTarget(req.Target)
	if err != nil {
		_ = socks.WriteReply(conn, socks.RepHostUnreachable, netip.AddrPort{})
		s.logger.Debug("failed to resolve the target", "target", req.Target.String(), "error", err.Error())
		return
	}

	// Таймаут установки соединения: правило переопределяет общий.
	target, err := s.dialTarget(addresses, connectTimeout(rule, cfg))
	if err != nil {
		s.logger.Debug("failed to connect to the target", "target", req.Target.String(), "error", err.Error())
		_ = socks.WriteReply(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer s.closeTracked(target)

	bound := localAddrPort(target)
	if err := socks.WriteReply(conn, socks.RepSuccess, bound); err != nil {
		return
	}

	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	// Согласование завершено; с этого момента действует таймаут простоя.
	_ = conn.SetDeadline(time.Time{})

	s.logger.Info("session established", "client", remote.String(), "target", req.Target.String(), "command", "connect")

	// Таймаут простоя: правило переопределяет общий.
	applyTCPFinWait(target, cfg)

	result := relay.Relay(relay.Wrap(conn), relay.Wrap(target), ioTimeout(rule, cfg, false), s.counters)
	s.logger.Debug("session ended", "client", remote.String(),
		"to_client", fmt.Sprint(result.BytesToClient), "to_target", fmt.Sprint(result.BytesToTarget),
		"err_client", fmt.Sprint(result.ErrClient), "err_target", fmt.Sprint(result.ErrTarget))
}

// handleBind обслуживает запрос BIND.
func (s *Server) handleBind(conn net.Conn, req *socks.Request, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
	// Адрес и порт из запроса задают сторону, которая подключится к
	// серверу. Сам сервер слушает на своём локальном адресе.
	expected := netip.AddrPortFrom(req.Target.Addr, req.Target.Port)

	addresses, err := s.resolveTarget(req.Target)
	if err != nil {
		_ = socks.WriteReply(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}
	address := addresses[0].String()

	listener, err := s.listenBind(conn)
	if err != nil {
		s.logger.Debug("failed to listen for a bind request", "address", address, "error", err.Error())
		_ = socks.WriteReply(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer listener.Close()

	bound := localAddrPortFrom(listener.Addr())
	if err := socks.WriteReply(conn, socks.RepSuccess, bound); err != nil {
		return
	}

	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer s.releaseSession()

	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	// Подключение принимается только от стороны, указанной в запросе.
	bindDeadline(listener, connectTimeout(rule, cfg))
	peer, err := s.acceptBind(listener, expected, remote)
	if err != nil {
		s.logger.Debug("no peer connected for a bind request", "address", address, "error", err.Error())
		return
	}
	defer s.closeTracked(peer)

	// Второй ответ сообщает клиенту, где находится противоположная
	// сторона.
	peerAddr := localAddrPort(peer)
	if err := socks.WriteReply(conn, socks.RepSuccess, peerAddr); err != nil {
		return
	}

	_ = conn.SetDeadline(time.Time{})
	s.logger.Info("session established", "client", remote.String(), "target", address, "command", "bind")

	applyTCPFinWait(peer, cfg)
	result := relay.Relay(relay.Wrap(conn), relay.Wrap(peer), ioTimeout(rule, cfg, false), s.counters)
	s.logger.Debug("session ended", "client", remote.String(),
		"to_client", fmt.Sprint(result.BytesToClient), "to_target", fmt.Sprint(result.BytesToTarget),
		"err_client", fmt.Sprint(result.ErrClient), "err_target", fmt.Sprint(result.ErrTarget))
}

// handleUDPAssociate обслуживает запрос UDP ASSOCIATE.
func (s *Server) handleUDPAssociate(conn net.Conn, req *socks.Request, remote netip.Addr, remotePort uint16, method, user string, rule *config.Rule, cfg *config.Config) {
	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer s.releaseSession()

	// Клиент указывает в запросе адрес и порт, с которых будет отправлять
	// пакеты. Пустой адрес означает, что источник неизвестен.
	expected := netip.AddrPortFrom(req.Target.Addr, req.Target.Port)
	association, err := s.udp.create(conn, remote, remotePort, expected, method, user, rule, cfg)
	if err != nil {
		s.logger.Debug("failed to create a UDP association", "client", remote.String(), "error", err.Error())
		_ = socks.WriteReply(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer association.close()

	bound := association.clientEndpoint()
	if err := socks.WriteReply(conn, socks.RepSuccess, bound); err != nil {
		return
	}

	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer s.releaseSession()

	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	s.logger.Info("session established", "client", remote.String(), "command", "udp associate")

	// Ассоциация завершается, когда клиент закрывает соединение или
	// истекает таймаут сессии. Правило переопределяет общий таймаут.
	idle := ioTimeout(rule, cfg, true)
	if idle > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
	}
	_, _ = conn.Read(make([]byte, 1))

	s.logger.Debug("session ended", "client", remote.String(), "command", "udp associate")
}

// resolveTarget возвращает адреса назначения запроса.
//
// Запрос с именем узла разрешается системным преобразователем имён. Адреса
// упорядочены: сначала адреса IPv4, затем IPv6. Перебор позволяет установить
// соединение, даже если первый адрес недоступен: частое дело, когда имя
// разрешается и в IPv4, и в IPv6, а связности IPv6 нет.
//
// Запрос с адресом даёт единственный адрес.
func (s *Server) resolveTarget(target socks.Target) ([]netip.AddrPort, error) {
	if target.Domain != "" {
		host := socks.NormalizeDomain(target.Domain)
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errors.New("no addresses for " + host)
		}
		return orderAddresses(ips, target.Port), nil
	}
	if !target.Addr.IsValid() {
		return nil, errors.New("no destination")
	}
	return []netip.AddrPort{netip.AddrPortFrom(target.Addr, target.Port)}, nil
}

// orderAddresses упорядочивает адреса: сначала IPv4, затем IPv6.
//
// Порядок внутри семейства сохраняется таким, каким его вернул
// преобразователь имён.
func orderAddresses(ips []net.IP, port uint16) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(ips))
	var v6 []netip.AddrPort
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			out = append(out, netip.AddrPortFrom(addr, port))
			continue
		}
		v6 = append(v6, netip.AddrPortFrom(addr, port))
	}
	return append(out, v6...)
}

// replyForDialError сопоставляет ошибку установления соединения с ответом
// протокола SOCKS.
func replyForDialError(err error) socks.Reply {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var dnsErr *net.DNSError
		if errors.As(opErr.Err, &dnsErr) {
			return socks.RepHostUnreachable
		}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return socks.RepConnectionRefused
	case strings.Contains(msg, "network is unreachable"):
		return socks.RepNetworkUnreachable
	case strings.Contains(msg, "no route to host"):
		return socks.RepHostUnreachable
	default:
		return socks.RepFailure
	}
}

// localAddrPort возвращает локальный адрес соединения.
func localAddrPort(conn net.Conn) netip.AddrPort {
	addr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port))
}

// localAddrPortFrom возвращает адрес прослушивающего сокета.
func localAddrPortFrom(addr net.Addr) netip.AddrPort {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ip, _ := netip.AddrFromSlice(tcpAddr.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(tcpAddr.Port))
}
