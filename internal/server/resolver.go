package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Resolver преобразует имя узла в список адресов.
//
// Интерфейс позволяет подменять преобразователь в тестах, не меняя
// глобальное состояние пакета. Контекст ограничивает время ожидания:
// разрешение имени не должно задерживать сессию бесконечно.
type Resolver interface {
	// LookupIP возвращает адреса узла по его имени.
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
}

// systemResolver — преобразователь, использующий системные настройки
// узла.
type systemResolver struct{}

// LookupIP возвращает адреса узла, разрешённые системным преобразователем.
func (systemResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return canonicalAddrs(ips), nil
}

// defaultResolver возвращает преобразователь по умолчанию.
func defaultResolver() Resolver {
	return systemResolver{}
}

// canonicalAddrs приводит адреса к каноническому виду.
//
// IPv4-mapped адреса IPv6 переводятся в IPv4: сетевой стек устанавливает
// соединение с IPv4-назначением, поэтому и проверки доступа, и ключи
// сокетов должны использовать одинаковое представление адреса.
func canonicalAddrs(ips []net.IP) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		out = append(out, addr)
	}
	return out
}

// onlyIPv4Addrs оставляет только адреса IPv4.
//
// Протокол SOCKS4 не умеет ни запросить, ни сообщить адрес IPv6, поэтому
// такие адреса нельзя использовать как назначение.
func onlyIPv4Addrs(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if addr.Unmap().Is4() {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

// errNoAddresses — имя разрешено, но адресов в ответе нет.
var errNoAddresses = errors.New("no addresses for the host name")

// resolveHost разрешает имя узла и возвращает канонические адреса.
//
// Имя уже проверено и канонизировано: передаём его в DNS без преобразований.
func (s *Server) resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" {
		return nil, errors.New("empty host name")
	}
	resolver := s.resolver
	if resolver == nil {
		resolver = defaultResolver()
	}
	// Одновременные запросы одного имени выполняют один DNS-запрос.
	addrs, err := s.resolveGroup.do(ctx, host, func(ctx context.Context) ([]netip.Addr, error) {
		return resolver.LookupIP(ctx, host)
	})
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errNoAddresses
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.IsValid() {
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		return nil, errNoAddresses
	}
	return out, nil
}
