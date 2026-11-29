package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"hemwire/internal/auth/htpasswd"
	"hemwire/internal/config"
	"hemwire/internal/socks"
)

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
func (s *Server) authenticatePrimary(credentials *credentialSet, user, password string) (*htpasswd.File, error) {
	if !s.acquireAuth() {
		return nil, errors.New("too many concurrent authentications")
	}
	defer s.releaseAuth()
	return credentials.verifyPrimary(user, password)
}

// authenticateRule проверяет учётные данные по файлу правила.
//
// Функция вызывается после выбора правила: она подтверждает, что пароль
// действителен для этого правила, а не только для объединённого набора.
func (s *Server) authenticateRule(credentials *credentialSet, rule *config.Rule, user, password string, verified *htpasswd.File) error {
	if verified == nil {
		if len(rule.PasswordFiles) != 0 {
			return errors.New("rule requires authenticated credentials")
		}
		return nil
	}
	if verified == credentials.effectiveFile(rule) {
		// Только этот снимок уже подтвердил пароль при согласовании.
		return nil
	}
	if !s.acquireAuth() {
		return errors.New("too many concurrent authentications")
	}
	defer s.releaseAuth()
	return credentials.verifyRule(rule, user, password)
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
	if len(cfg.External) > 0 && cfg.ExternalRotation != "same-same" {
		local, err := externalAddress(ctx, address, cfg)
		if err != nil {
			return nil, err
		}
		dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}
	return dialer.DialContext(ctx, "tcp", address.String())
}

// externalAddress выбирает только адрес из списка external. UDP connect
// запрашивает маршрут у ядра без отправки датаграмм.
func externalAddress(ctx context.Context, dst netip.AddrPort, cfg *config.Config) (netip.Addr, error) {
	addrs := externalAddrs(cfg)
	is4 := dst.Addr().Unmap().Is4()
	// Для режимов без выбора маршрута достаточно первого подходящего
	// адреса: перебор не выделяет память.
	first := netip.Addr{}
	count := 0
	for _, addr := range addrs {
		if addr.Is4() == is4 {
			if count == 0 {
				first = addr
			}
			count++
		}
	}
	if count == 0 {
		return netip.Addr{}, fmt.Errorf("no external address for %s", dst)
	}
	if cfg.ExternalRotation != "route" {
		return first, nil
	}
	candidates := make([]netip.Addr, 0, count)
	for _, addr := range addrs {
		if addr.Is4() == is4 {
			candidates = append(candidates, addr)
		}
	}
	probe := func(local net.Addr) (netip.Addr, error) {
		d := net.Dialer{LocalAddr: local}
		conn, err := d.DialContext(ctx, "udp", dst.String())
		if err != nil {
			return netip.Addr{}, err
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
	}
	preferred, err := probe(nil)
	if err == nil {
		for _, addr := range candidates {
			if addr == preferred {
				return addr, nil
			}
		}
	}
	// Если предпочтительный адрес не разрешён конфигурацией, проверяем
	// наличие маршрута с каждым из разрешённых исходных адресов.
	for _, addr := range candidates {
		if err = ctx.Err(); err != nil {
			return netip.Addr{}, err
		}
		if _, err = probe(net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0))); err == nil {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no usable external address for %s: %w", dst, err)
}

// normalizeUser убирает украшения, которые некоторые клиенты добавляют к
// имени пользователя.
func normalizeUser(user string) string {
	return strings.TrimSpace(user)
}

// externalAddrs возвращает разобранные внешние адреса конфигурации.
//
// Конфигурация, прошедшая проверку, содержит готовые адреса; запасной
// разбор поддерживает конфигурации, собранные вручную в тестах.
func externalAddrs(cfg *config.Config) []netip.Addr {
	if len(cfg.ExternalAddrs) > 0 || len(cfg.External) == 0 {
		return cfg.ExternalAddrs
	}
	out := make([]netip.Addr, 0, len(cfg.External))
	for _, text := range cfg.External {
		if addr, err := netip.ParseAddr(text); err == nil {
			out = append(out, addr.Unmap())
		}
	}
	return out
}
