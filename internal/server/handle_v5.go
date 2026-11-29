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
func (s *Server) handleV5(conn net.Conn, reader *bufio.Reader, remote netip.Addr, remotePort uint16, state *runtimeConfig) {
	cfg := state.cfg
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
	// password хранится только на время согласования: после выбора
	// правила пароль подтверждается его файлом и больше не нужен.
	// Открытый пароль не попадает ни в журнал, ни в долгоживущую сессию.
	var password string
	authenticated := false
	switch method {
	case "none":
		if err := socks.WriteMethodSelection(conn, socks.AuthNone); err != nil {
			return
		}
	case "username":
		if err := socks.WriteMethodSelection(conn, socks.AuthUsername); err != nil {
			return
		}
		name, secret, err := socks.ReadUsernamePassword(reader)
		if err != nil {
			s.logger.Debug("failed to read the credentials", "client", remote.String(), "error", err.Error())
			return
		}
		user = normalizeUser(name)
		password = secret
		// Первичная проверка идёт по объединённому набору файлов: на этом
		// этапе ещё неизвестно, какое правило применится к запросу.
		if err := s.authenticatePrimary(state.credentials, user, password); err != nil {
			// Статус должен дойти до клиента до закрытия соединения.
			_ = socks.WriteUsernamePasswordStatus(conn, false)
			_ = socks.Flush(conn)
			s.counters.AuthFailure()
			s.logger.Info("authentication failed", "client", remote.String(), "user", user, "error", err.Error())
			return
		}
		authenticated = true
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

	// Правила решают, разрешён ли запрос. Назначение готовится один раз:
	// имя узла разрешается один раз, а правила оцениваются для каждого
	// полученного адреса.
	plan, err := s.prepareTarget(req.Target, cfg)
	if err != nil {
		s.counters.RuleBlock()
		s.logger.Info("failed to resolve the target", "client", remote.String(), "target", req.Target.String(), "error", err.Error())
		_ = socks.WriteReply(conn, socks.RepHostUnreachable, netip.AddrPort{})
		return
	}

	switch req.Command {
	case socks.CmdConnect:
		// Правила и резервы оцениваются для каждого адреса отдельно,
		// поэтому проверка и установление соединения неразделимы.
		s.handleConnect(conn, reader, req, plan, remote, remotePort, method, user, password, authenticated, state)
	case socks.CmdBind:
		decision, ok := s.selectDecision(req, plan, remote, remotePort, method, user, state)
		if !ok {
			s.counters.RuleBlock()
			s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		// Пределы правила socks действуют и для команды BIND: место
		// резервируется на одном снимке правил, на котором выбрано правило.
		rules := state.rules
		if !rules.acquire(decision.Rule) {
			s.counters.RuleBlock()
			s.logger.Warn("request rejected by session limit", "client", remote.String(),
				"rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		defer rules.release(decision.Rule)
		if !s.confirmRule(conn, decision.Rule, user, password, authenticated, remote, state) {
			return
		}
		s.handleBind(conn, reader, req, plan, remote, decision.Rule, cfg)
	case socks.CmdUDPAssociate:
		decision, ok := s.selectDecision(req, plan, remote, remotePort, method, user, state)
		if !ok {
			s.counters.RuleBlock()
			s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		// Пределы правила socks действуют и для команды UDP ASSOCIATE.
		rules := state.rules
		if !rules.acquire(decision.Rule) {
			s.counters.RuleBlock()
			s.logger.Warn("request rejected by session limit", "client", remote.String(),
				"rule", ruleDescription(decision.Rule))
			_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
			return
		}
		defer rules.release(decision.Rule)
		if !s.confirmRule(conn, decision.Rule, user, password, authenticated, remote, state) {
			return
		}
		s.handleUDPAssociate(conn, req, remote, remotePort, method, user, decision.Rule, cfg)
	default:
		_ = socks.WriteReply(conn, socks.RepCommandNotSupported, netip.AddrPort{})
	}
}

// confirmRule подтверждает учётные данные действующим файлом правила.
//
// Правило с собственными файлами не принимает пароль, подтверждённый только
// общими файлами: иначе ограничение правила обходилось бы паролем из
// другого источника. Отказ отправляется клиенту до выполнения команды.
func (s *Server) confirmRule(conn net.Conn, rule *config.Rule, user, password string, authenticated bool, remote netip.Addr, state *runtimeConfig) bool {
	if !authenticated {
		return true
	}
	if err := s.authenticateRule(state.credentials, rule, user, password); err != nil {
		s.counters.AuthFailure()
		s.logger.Info("authentication failed", "client", remote.String(), "user", user,
			"rule", ruleDescription(rule), "error", err.Error())
		_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
		return false
	}
	return true
}

// selectDecision выбирает правило для запроса.
//
// Для каждого адреса назначения правила оцениваются отдельно: имя узла и
// адрес доступны правилам одновременно, поэтому запрет по сети действует и
// на запрос с именем узла.
//
// Возвращается решение по первому разрешённому адресу. Если ни один адрес
// не разрешён, возвращается решение по последнему совпавшему правилу —
// оно объясняет причину отказа.
func (s *Server) selectDecision(req *socks.Request, plan targetPlan, remote netip.Addr, remotePort uint16, method, user string, state *runtimeConfig) (decision, bool) {
	info := s.requestInfo(req, plan, remote, remotePort, method, user)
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

// requestInfo собирает сведения о запросе для оценки правил.
func (s *Server) requestInfo(req *socks.Request, plan targetPlan, remote netip.Addr, remotePort uint16, method, user string) requestInfo {
	info := requestInfo{
		Src:           remote.Unmap(),
		SrcPort:       remotePort,
		Dst:           req.Target.Addr.Unmap(),
		DstPort:       req.Target.Port,
		Host:          plan.host,
		Command:       commandToConfig(req.Command),
		Protocol:      config.ProtoTCP,
		ProxyProtocol: config.SocksV5,
		Method:        method,
		User:          user,
	}
	if req.Command == socks.CmdUDPAssociate {
		info.Protocol = config.ProtoUDP
	}
	return info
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
	return s.state.Load().rules.matchSocks(info)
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
//
// Адреса назначения перебираются по одному: для каждого адреса правила
// оцениваются отдельно, и только разрешённый адрес используется для
// установления соединения. Поэтому ограничение доступа нельзя обойти ни
// указанием имени узла, ни перебором адресов ответа DNS.
func (s *Server) handleConnect(conn net.Conn, reader *bufio.Reader, req *socks.Request, plan targetPlan, remote netip.Addr, remotePort uint16, method, user, password string, authenticated bool, state *runtimeConfig) {
	cfg := state.cfg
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

	info := s.requestInfo(req, plan, remote, remotePort, method, user)
	// Снимок правил используется и для оценки, и для резервирования места:
	// после перечитывания конфигурации счётчики относятся к прежним
	// правилам, и освобождать место нужно в них же.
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
		// Учётные данные подтверждаются действующим файлом правила: до
		// установления соединения пароль не должен приниматься, если он
		// принадлежит другому набору файлов. Пустой пароль допустим по
		// RFC 1929, поэтому решение принимает флаг аутентификации, а не
		// сам пароль.
		if authenticated {
			if err := s.authenticateRule(state.credentials, decision.Rule, user, password); err != nil {
				s.counters.AuthFailure()
				s.logger.Info("authentication failed", "client", remote.String(), "user", user,
					"rule", ruleDescription(decision.Rule), "error", err.Error())
				_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
				return
			}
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

		bound := localAddrPort(target)
		if err := socks.WriteReply(conn, socks.RepSuccess, bound); err != nil {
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

		// Согласование завершено; с этого момента действует таймаут простоя.
		_ = conn.SetDeadline(time.Time{})

		s.logger.Info("session established", "client", remote.String(), "target", req.Target.String(), "command", "connect")

		// Таймаут простоя: правило переопределяет общий.
		applyTCPFinWait(target, cfg)

		result := relay.Relay(relay.Wrap(conn), relay.Wrap(target), ioTimeout(decision.Rule, cfg, false), s.counters)
		s.logger.Debug("session ended", "client", remote.String(),
			"to_client", fmt.Sprint(result.BytesToClient), "to_target", fmt.Sprint(result.BytesToTarget),
			"err_client", fmt.Sprint(result.ErrClient), "err_target", fmt.Sprint(result.ErrTarget))
		return
	}

	// Ни один адрес не подошёл: отказ.
	if lastErr != nil {
		s.logger.Debug("failed to connect to the target", "target", req.Target.String(), "error", lastErr.Error())
		_ = socks.WriteReply(conn, replyForDialError(lastErr), netip.AddrPort{})
		return
	}
	s.counters.RuleBlock()
	s.logger.Info("request blocked", "client", remote.String(), "target", req.Target.String(), "rule", ruleDescription(blocked))
	_ = socks.WriteReply(conn, socks.RepNotAllowed, netip.AddrPort{})
}

// handleBind обслуживает запрос BIND.
func (s *Server) handleBind(conn net.Conn, reader *bufio.Reader, req *socks.Request, plan targetPlan, remote netip.Addr, rule *config.Rule, cfg *config.Config) {
	// Адрес и порт из запроса задают сторону, которая подключится к
	// серверу. Сам сервер слушает на своём локальном адресе.
	//
	// Ожидаемые адреса берутся из подготовленного назначения: имя узла
	// разрешено один раз, поэтому участник BIND проверяется по тем же
	// адресам, что проверялись правилами.
	expected := bindExpectation(plan)

	address := plan.host
	if address == "" {
		address = req.Target.Addr.String()
	}

	listener, err := s.listenBind(conn)
	if err != nil {
		s.logger.Debug("failed to listen for a bind request", "address", address, "error", err.Error())
		_ = socks.WriteReply(conn, replyForDialError(err), netip.AddrPort{})
		return
	}
	defer s.closeTrackedListener(listener)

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
	if !s.trackConn(peer) {
		return
	}
	defer s.closeTracked(peer)

	// Второй ответ сообщает клиенту, где находится противоположная
	// сторона.
	peerAddr := localAddrPort(peer)
	if err := socks.WriteReply(conn, socks.RepSuccess, peerAddr); err != nil {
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

	// Место в общем счётчике сессий уже зарезервировано выше: ассоциация
	// занимает его до своего завершения. Повторное резервирование сдвигало
	// счётчик и обходило предел числа сессий.
	s.counters.Session()
	s.counters.SessionStart()
	defer s.counters.SessionEnd()

	s.logger.Info("session established", "client", remote.String(), "command", "udp associate")

	// Согласование завершено: общий дедлайн сбрасывается, иначе он может
	// оборвать ассоциацию раньше времени.
	_ = conn.SetDeadline(time.Time{})

	// Ассоциация завершается, когда клиент закрывает соединение или
	// истекает таймаут простоя. Таймаут простоя отсчитывается по
	// активности UDP-трафика, поэтому чтение из управляющего соединения
	// выполняется без предельного времени: обмен пакетами не должен
	// прерываться по истечении таймаута.
	_, _ = conn.Read(make([]byte, 1))

	s.logger.Debug("session ended", "client", remote.String(), "command", "udp associate")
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
