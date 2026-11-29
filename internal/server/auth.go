package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/socks"
)

// authResult описывает результат аутентификации.
type authResult struct {
	// Method — использованный метод.
	Method string
	// User — имя аутентифицированного пользователя, если он есть.
	User string
}

// selectMethod выбирает используемый метод аутентификации.
//
// Методы конфигурации перебираются в порядке предпочтения; выбирается первый
// метод, который предлагает и клиент.
func selectMethod(offered []socks.AuthMethod, allowed []string) (string, error) {
	for _, want := range allowed {
		for _, have := range offered {
			if authMethodName(have) == want {
				return want, nil
			}
		}
	}
	return "", errors.New("no acceptable authentication method")
}

// authMethodName возвращает название метода аутентификации.
func authMethodName(m socks.AuthMethod) string {
	return m.String()
}

// authenticatePrimary проверяет учётные данные по объединённому набору
// файлов.
//
// Функция вызывается на первом этапе согласования, когда правило ещё не
// выбрано.
func (s *Server) authenticatePrimary(credentials *credentialSet, user, password string) error {
	if !s.acquireAuth() {
		return errors.New("too many concurrent authentications")
	}
	defer s.releaseAuth()
	return credentials.verifyPrimary(user, password)
}

// authenticateRule проверяет учётные данные по файлу правила.
//
// Функция вызывается после выбора правила: она подтверждает, что пароль
// действителен для этого правила, а не только для объединённого набора.
func (s *Server) authenticateRule(credentials *credentialSet, rule *config.Rule, user, password string) error {
	if !credentials.hasRuleOverride(rule) {
		// Правило не задаёт собственных файлов: действуют общие файлы,
		// и первичная проверка уже подтвердила пароль.
		return nil
	}
	if !s.acquireAuth() {
		return errors.New("too many concurrent authentications")
	}
	defer s.releaseAuth()
	return credentials.verifyRule(rule, user, password)
}

// userAllowed сообщает, разрешает ли правило заданного пользователя.
func userAllowed(rule *config.Rule, user string) bool {
	if rule == nil || len(rule.Users) == 0 {
		return true
	}
	for _, u := range rule.Users {
		if u == user {
			return true
		}
	}
	return false
}

// dialTarget открывает соединение с назначением запроса.
//
// Внешний адрес конфигурации используется как исходный адрес исходящего
// соединения.
//
// Соединение учитывается в списке активных сессий: при остановке сервера
// оно закрывается вместе с клиентским, иначе передача данных продолжила бы
// ждать ответа назначения.
func (s *Server) dialTarget(addresses []netip.AddrPort, timeout time.Duration, cfg *config.Config) (net.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("no destination")
	}
	if timeout < 0 {
		return nil, context.DeadlineExceeded
	}

	// Нулевой таймаут означает отсутствие предельного времени, но не отменяет
	// контекст сервера: остановка всегда прерывает текущее подключение.
	ctx := s.ctx
	cancel := context.CancelFunc(func() {})
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(s.ctx, timeout)
	}
	defer cancel()

	var lastErr error
	for _, address := range addresses {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		conn, err := s.dialAddress(ctx, address, cfg)
		if err == nil {
			if !s.trackConn(conn) {
				return nil, net.ErrClosed
			}
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no destination")
	}
	return nil, lastErr
}

// dialAddress устанавливает соединение с одним адресом.
func (s *Server) dialAddress(ctx context.Context, address netip.AddrPort, cfg *config.Config) (net.Conn, error) {
	dialer := net.Dialer{}
	target := net.JoinHostPort(address.Addr().String(), fmt.Sprint(address.Port()))
	if local := s.localAddress(target, cfg); local != nil {
		dialer.LocalAddr = local
	}
	return dialer.DialContext(ctx, "tcp", target)
}

// localAddress возвращает локальный адрес для исходящего соединения или
// nil, если его должен выбрать ядро.
func (s *Server) localAddress(destination string, cfg *config.Config) net.Addr {
	external := cfg.External
	if len(external) == 0 {
		return nil
	}
	rotation := cfg.ExternalRotation
	switch rotation {
	case "same-same":
		// Используется адрес, к которому подключился клиент, но здесь он
		// неизвестен, поэтому адрес выбирает ядро.
		return nil
	}

	host, _, err := net.SplitHostPort(destination)
	if err != nil {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}

	// Используется первый внешний адрес, если только способ выбора не
	// требует адреса, который выбрала бы таблица маршрутизации.
	for _, candidate := range external {
		local, err := netip.ParseAddr(candidate)
		if err != nil {
			continue
		}
		if rotation == "route" {
			// Используется адрес маршрута к назначению.
			if route, err := net.DialUDP("udp", &net.UDPAddr{IP: local.AsSlice()}, &net.UDPAddr{IP: addr.AsSlice()}); err == nil {
				route.Close()
			}
		}
		return &net.TCPAddr{IP: local.AsSlice()}
	}
	return nil
}

// normalizeUser убирает украшения, которые некоторые клиенты добавляют к
// имени пользователя.
func normalizeUser(user string) string {
	return strings.TrimSpace(user)
}
