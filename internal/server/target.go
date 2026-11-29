package server

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/hostname"
	"hemwire/internal/socks"
)

// targetPlan — подготовленное назначение запроса.
//
// Назначение готовится один раз: имя узла разрешается один раз, а адреса
// приводятся к каноническому виду. Все решения о доступе принимаются по
// этому плану, поэтому подключение никогда не выполняется к адресу,
// который не был проверен.
type targetPlan struct {
	// host — нормализованное имя узла, если запрос содержал имя.
	host string
	// port — порт назначения.
	port uint16
	// addrs — канонические адреса назначения в порядке предпочтения.
	addrs []netip.Addr
}

// prepareTarget готовит назначение запроса.
//
// Разрешение имени ограничено общим бюджетом времени и отменяется при
// остановке сервера: вынесенное разрешение не должно создавать
// неограниченного ожидания.
func (s *Server) prepareTarget(target socks.Target, cfg *config.Config) (targetPlan, error) {
	plan := targetPlan{port: target.Port}
	if target.Domain != "" {
		name, err := hostname.Canonical(target.Domain)
		if err != nil {
			return plan, err
		}
		plan.host = name
		ctx, cancel := s.resolveContext(cfg)
		defer cancel()
		addrs, err := s.resolveHost(ctx, plan.host)
		if err != nil {
			return plan, err
		}
		plan.addrs = orderAddrs(addrs)
		return plan, nil
	}
	if !target.Addr.IsValid() {
		return plan, errors.New("no destination")
	}
	addr := target.Addr.Unmap()
	plan.addrs = []netip.Addr{addr}
	return plan, nil
}

// resolveContext возвращает контекст для разрешения имени узла.
//
// Ограничение по времени не даёт разрешению задержать сессию бесконечно,
// а отмена сервера прерывает ожидание при остановке.
func (s *Server) resolveContext(cfg *config.Config) (context.Context, context.CancelFunc) {
	timeout := cfg.Timeout.ConnectDuration()
	if timeout <= 0 {
		timeout = cfg.Timeout.NegotiateDuration()
	}
	if timeout <= 0 {
		return context.WithCancel(s.ctx)
	}
	return context.WithTimeout(s.ctx, timeout)
}

// orderAddrs упорядочивает адреса: сначала IPv4, затем IPv6.
//
// Порядок внутри семейства сохраняется таким, каким его вернул
// преобразователь имён. IPv4 предпочтительнее: связность IPv6 встречается
// реже, а перебор адресов позволяет установить соединение и в этом случае.
func orderAddrs(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	var v6 []netip.Addr
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.Is4() {
			out = append(out, addr)
			continue
		}
		v6 = append(v6, addr)
	}
	return append(out, v6...)
}

// connectDeadline возвращает общий бюджет времени на установление
// соединения.
//
// Нулевое значение означает, что бюджет не ограничен.
func connectDeadline(cfg *config.Config) time.Time {
	budget := cfg.Timeout.ConnectDuration()
	if budget <= 0 {
		return time.Time{}
	}
	return time.Now().Add(budget)
}

// candidateTimeout возвращает предельное время одной попытки установления
// соединения.
//
// Правило задаёт время отдельной попытки, а общий бюджет ограничивает всю
// последовательность попыток: перебор адресов не должен длиться дольше
// настроенного времени.
func candidateTimeout(rule *config.Rule, cfg *config.Config, deadline time.Time) time.Duration {
	timeout := connectTimeout(rule, cfg)
	if deadline.IsZero() {
		return timeout
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return remaining
	}
	if timeout <= 0 || timeout > remaining {
		return remaining
	}
	return timeout
}
