package server

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/relay"
	"hemwire/internal/socks"
)

// handleV4 обслуживает клиента, говорящего на SOCKS4 или SOCKS4a.
//
// У SOCKS4 нет собственной аутентификации: имя пользователя из запроса
// используется для идентификации клиента, но не проверяется.
func (s *Server) handleV4(conn net.Conn, reader *bufio.Reader, remote netip.Addr, remotePort uint16, cfg *config.Config) {
	req, err := socks.ReadRequest4(reader)
	if err != nil {
		// SOCKS4 не различает причины отказа: клиент получает отказ с
		// кодом 91.
		if errors.Is(err, socks.ErrCommandNotSupported) {
			_ = socks.WriteReply4(conn, socks.RepCommandNotSupported, netip.AddrPort{})
		}
		s.logger.Debug("failed to read the request", "client", remote.String(), "error", err.Error())
		return
	}

	// Правила решают, разрешён ли запрос.
	decision := s.evaluateRequestV4(req, remote, remotePort)
	if !decision.Allowed {
		s.counters.RuleBlock()
		s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(decision.Rule))
		_ = socks.WriteReply4(conn, socks.RepNotAllowed, netip.AddrPort{})
		return
	}

	// Пределы правила socks: число одновременных сессий и частоту их
	// установления. Правило резервирует место на время сессии.
	rules := s.rules.Load()
	if !rules.acquire(decision.Rule) {
		s.counters.RuleBlock()
		s.logger.Warn("request rejected by session limit", "client", remote.String(),
			"rule", ruleDescription(decision.Rule))
		_ = socks.WriteReply4(conn, socks.RepNotAllowed, netip.AddrPort{})
		return
	}
	defer rules.release(decision.Rule)

	switch req.Command {
	case socks.CmdConnect:
		s.handleConnectV4(conn, req, remote, decision.Rule, cfg)
	case socks.CmdBind:
		s.handleBindV4(conn, req, remote, decision.Rule, cfg)
	default:
		_ = socks.WriteReply4(conn, socks.RepCommandNotSupported, netip.AddrPort{})
	}
}

// evaluateRequestV4 оценивает правила socks для запроса SOCKS4.
func (s *Server) evaluateRequestV4(req *socks.Request, remote netip.Addr, remotePort uint16) decision {
	info := requestInfo{
		Src:           remote,
		SrcPort:       remotePort,
		Dst:           req.Target.Addr,
		DstPort:       req.Target.Port,
		Host:          req.Target.Domain,
		Command:       commandToConfig(req.Command),
		Protocol:      config.ProtoTCP,
		ProxyProtocol: config.SocksV4,
		Method:        "none",
	}
	return s.rules.Load().matchSocks(info)
}

// handleConnectV4 обслуживает запрос CONNECT клиента SOCKS4.
func (s *Server) handleConnectV4(conn net.Conn, req *socks.Request, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
	addresses, err := s.resolveTarget(req.Target)
	if err != nil {
		_ = socks.WriteReply4(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}

	// Таймаут установки соединения: правило переопределяет общий.
	target, err := s.dialTarget(addresses, connectTimeout(rule, cfg))
	if err != nil {
		s.logger.Debug("failed to connect to the target", "target", req.Target.String(), "error", err.Error())
		_ = socks.WriteReply4(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer s.closeTracked(target)

	if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPort(target)); err != nil {
		return
	}

	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	_ = conn.SetDeadline(time.Time{})
	s.logger.Info("session established", "client", remote.String(), "target", req.Target.String(), "command", "connect")

	// Таймаут простоя: правило переопределяет общий.
	applyTCPFinWait(target, cfg)
	result := relay.Relay(relay.Wrap(conn), relay.Wrap(target), ioTimeout(rule, cfg, false), s.counters)
	s.logger.Debug("session ended", "client", remote.String(),
		"to_client", result.BytesToClient, "to_target", result.BytesToTarget)
}

// handleBindV4 обслуживает запрос BIND клиента SOCKS4.
func (s *Server) handleBindV4(conn net.Conn, req *socks.Request, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply4(conn, socks.RepFailure, netip.AddrPort{})
		return
	}
	defer s.releaseSession()

	// Адрес и порт из запроса задают сторону, которая подключится к
	// серверу. Сам сервер слушает на своём локальном адресе.
	expected := netip.AddrPortFrom(req.Target.Addr, req.Target.Port)

	addresses, err := s.resolveTarget(req.Target)
	if err != nil {
		_ = socks.WriteReply4(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}
	address := addresses[0].String()

	listener, err := s.listenBind(conn)
	if err != nil {
		_ = socks.WriteReply4(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer listener.Close()

	if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPortFrom(listener.Addr())); err != nil {
		return
	}

	// Предел числа одновременных сессий: при его достижении запрос
	// отклоняется.
	if !s.acquireSession() {
		s.counters.SessionError()
		s.logger.Warn("session limit reached", "client", remote.String(),
			"limit", cfg.MaxSessions)
		_ = socks.WriteReply4(conn, socks.RepFailure, netip.AddrPort{})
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
		return
	}
	defer s.closeTracked(peer)

	if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPort(peer)); err != nil {
		return
	}

	_ = conn.SetDeadline(time.Time{})
	s.logger.Info("session established", "client", remote.String(), "target", address, "command", "bind")

	applyTCPFinWait(peer, cfg)
	result := relay.Relay(relay.Wrap(conn), relay.Wrap(peer), ioTimeout(rule, cfg, false), s.counters)
	s.logger.Debug("session ended", "client", remote.String(),
		"to_client", result.BytesToClient, "to_target", result.BytesToTarget)
}
