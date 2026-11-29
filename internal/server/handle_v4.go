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
func (s *Server) handleV4(conn net.Conn, reader *bufio.Reader, remote netip.Addr, remotePort uint16, state *runtimeConfig) {
	cfg := state.cfg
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

	// Правила решают, разрешён ли запрос. Назначение готовится один раз:
	// имя узла разрешается один раз, а правила оцениваются для каждого
	// полученного адреса.
	plan, err := s.prepareTarget(req.Target, cfg)
	if err != nil {
		s.counters.RuleBlock()
		s.logger.Info("failed to resolve the target", "client", remote.String(), "target", req.Target.String(), "error", err.Error())
		_ = socks.WriteReply4(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}

	switch req.Command {
	case socks.CmdConnect:
		// Правила и резервы оцениваются для каждого адреса отдельно,
		// поэтому проверка и установление соединения неразделимы.
		s.handleConnectV4(conn, reader, req, plan, remote, remotePort, state)
	case socks.CmdBind:
		decision, ok := s.selectDecisionV4(req, plan, remote, remotePort, state)
		if !ok {
			s.counters.RuleBlock()
			s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply4(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		// Пределы правила socks действуют и для команды BIND: место
		// резервируется на одном снимке правил, на котором выбрано правило.
		rules := state.rules
		if !rules.acquire(decision.Rule) {
			s.counters.RuleBlock()
			s.logger.Warn("request rejected by session limit", "client", remote.String(),
				"rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply4(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		defer rules.release(decision.Rule)
		s.handleBindV4(conn, reader, req, plan, remote, decision.Rule, cfg)
	default:
		_ = socks.WriteReply4(conn, socks.RepCommandNotSupported, netip.AddrPort{})
	}
}

// selectDecisionV4 выбирает правило для запроса SOCKS4.
//
// Для каждого адреса назначения правила оцениваются отдельно: имя узла и
// адрес доступны правилам одновременно, поэтому запрет по сети действует и
// на запрос с именем узла.
func (s *Server) selectDecisionV4(req *socks.Request, plan targetPlan, remote netip.Addr, remotePort uint16, state *runtimeConfig) (decision, bool) {
	info := requestInfo{
		Src:           remote.Unmap(),
		SrcPort:       remotePort,
		Dst:           req.Target.Addr.Unmap(),
		DstPort:       req.Target.Port,
		Host:          plan.host,
		Command:       commandToConfig(req.Command),
		Protocol:      config.ProtoTCP,
		ProxyProtocol: config.SocksV4,
		Method:        "none",
	}
	rules := state.rules

	var last decision
	for _, addr := range plan.addrs {
		last = rules.matchSocksAddress(info, addr)
		if last.Allowed {
			return last, true
		}
	}
	return last, false
}

// handleConnectV4 обслуживает запрос CONNECT клиента SOCKS4.
//
// Адреса назначения перебираются по одному: для каждого адреса правила
// оцениваются отдельно, и только разрешённый адрес используется для
// установления соединения.
func (s *Server) handleConnectV4(conn net.Conn, reader *bufio.Reader, req *socks.Request, plan targetPlan, remote netip.Addr, remotePort uint16, state *runtimeConfig) {
	cfg := state.cfg
	// Формат запроса и ответа SOCKS4 допускает только адреса IPv4.
	// Назначение IPv6 невозможно ни запросить, ни сообщить клиенту,
	// поэтому такие адреса отбрасываются до установления соединения.
	plan.addrs = onlyIPv4Addrs(plan.addrs)
	if len(plan.addrs) == 0 {
		s.logger.Debug("the target has no IPv4 address", "target", req.Target.String())
		_ = socks.WriteReply4(conn, socks.RepHostUnreachable, netip.AddrPort{})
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

	info := requestInfo{
		Src:           remote.Unmap(),
		SrcPort:       remotePort,
		Dst:           req.Target.Addr.Unmap(),
		DstPort:       req.Target.Port,
		Host:          plan.host,
		Command:       commandToConfig(req.Command),
		Protocol:      config.ProtoTCP,
		ProxyProtocol: config.SocksV4,
		Method:        "none",
	}
	rules := state.rules
	deadline := connectDeadline(cfg)

	var lastErr error
	var blocked *config.Rule
	for _, addr := range plan.addrs {
		decision := rules.matchSocksAddress(info, addr)
		if !decision.Allowed {
			blocked = decision.Rule
			continue
		}
		// Пределы правила socks: число одновременных сессий и частоту их
		// установления. Правило резервирует место на время сессии.
		if !rules.acquire(decision.Rule) {
			s.counters.RuleBlock()
			s.logger.Warn("request rejected by session limit", "client", remote.String(),
				"rule", ruleDescription(decision.Rule))
			blocked = decision.Rule
			continue
		}

		// Таймаут установки соединения: правило переопределяет общий.
		addresses := []netip.AddrPort{netip.AddrPortFrom(addr, plan.port)}
		target, err := s.dialTarget(addresses, candidateTimeout(decision.Rule, cfg, deadline), cfg)
		if err != nil {
			// Неудачная попытка не должна удерживать место в правиле.
			rules.release(decision.Rule)
			lastErr = err
			s.logger.Debug("failed to connect to the target", "target", req.Target.String(),
				"address", addr.String(), "error", err.Error())
			continue
		}
		defer s.closeTracked(target)
		defer rules.release(decision.Rule)

		if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPort(target)); err != nil {
			return
		}

		// Данные, прочитанные вместе с запросом, передаются назначению
		// до остального трафика: иначе они были бы потеряны, потому что
		// дальнейшее чтение идёт уже из сокета.
		payload := takePendingPayload(reader)
		if !payload.empty() {
			if _, err := payload.forward(target, s.counters); err != nil {
				s.logger.Debug("failed to send the pending payload", "client", remote.String(), "error", err.Error())
				return
			}
		}

		s.counters.Session()
		s.counters.SessionStart()
		defer s.counters.SessionEnd()

		_ = conn.SetDeadline(time.Time{})
		s.logger.Info("session established", "client", remote.String(), "target", req.Target.String(), "command", "connect")

		// Таймаут простоя: правило переопределяет общий.
		applyTCPFinWait(target, cfg)
		result := relay.Relay(relay.Wrap(conn), relay.Wrap(target), ioTimeout(decision.Rule, cfg, false), s.counters)
		s.logger.Debug("session ended", "client", remote.String(),
			"to_client", result.BytesToClient, "to_target", result.BytesToTarget)
		return
	}

	// Ни один адрес не подошёл: отказ.
	if lastErr != nil {
		s.logger.Debug("failed to connect to the target", "target", req.Target.String(), "error", lastErr.Error())
		_ = socks.WriteReply4(conn, replyForDialError(lastErr), netip.AddrPort{})
		return
	}
	s.counters.RuleBlock()
	s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(blocked))
	_ = socks.WriteReply4(conn, socks.RepNotAllowed, netip.AddrPort{})
}

// handleBindV4 обслуживает запрос BIND клиента SOCKS4.
func (s *Server) handleBindV4(conn net.Conn, reader *bufio.Reader, req *socks.Request, plan targetPlan, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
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
	//
	// Ожидаемые адреса берутся из подготовленного назначения: имя узла
	// разрешено один раз, поэтому участник BIND проверяется по тем же
	// адресам, что проверялись правилами.
	plan.addrs = onlyIPv4Addrs(plan.addrs)
	if len(plan.addrs) == 0 {
		_ = socks.WriteReply4(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}
	expected := bindExpectation(plan)

	address := plan.host
	if address == "" {
		address = req.Target.Addr.String()
	}

	listener, err := s.listenBind(conn)
	if err != nil {
		_ = socks.WriteReply4(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer s.closeTrackedListener(listener)

	if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPortFrom(listener.Addr())); err != nil {
		return
	}

	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	// Подключение принимается только от стороны, указанной в запросе.
	bindDeadline(listener, connectTimeout(rule, cfg))
	peer, err := s.acceptBind(listener, expected, remote)
	if err != nil {
		return
	}
	if !s.trackConn(peer) {
		return
	}
	defer s.closeTracked(peer)

	if err := socks.WriteReply4(conn, socks.RepSuccess, localAddrPort(peer)); err != nil {
		return
	}

	// Данные, прочитанные вместе с запросом, сохраняются и передаются
	// принятому участнику: посторонний, отклонённый проверкой источника,
	// их не получает.
	payload := takePendingPayload(reader)
	if !payload.empty() {
		if _, err := payload.forward(peer, s.counters); err != nil {
			s.logger.Debug("failed to send the pending payload", "client", remote.String(), "error", err.Error())
			return
		}
	}

	_ = conn.SetDeadline(time.Time{})
	s.logger.Info("session established", "client", remote.String(), "target", address, "command", "bind")

	applyTCPFinWait(peer, cfg)
	result := relay.Relay(relay.Wrap(conn), relay.Wrap(peer), ioTimeout(rule, cfg, false), s.counters)
	s.logger.Debug("session ended", "client", remote.String(),
		"to_client", result.BytesToClient, "to_target", result.BytesToTarget)
}
