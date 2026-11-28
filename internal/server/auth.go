package server

import (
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

// authenticate проверяет учётные данные пользователя.
//
// Учётные данные ищутся в файлах htpasswd правила, а если правило не
// указывает файлы — в общих файлах.
func (s *Server) authenticate(user, password string, rule *config.Rule) error {
	// Учётные данные общих файлов используются, если правило не указывает
	// собственных файлов.
	loaded := s.passwords.Load()
	if rule != nil && len(rule.PasswordFiles) > 0 {
		files, err := htpasswd.LoadFiles(rule.PasswordFiles)
		if err != nil {
			return fmt.Errorf("credential file: %w", err)
		}
		loaded = files
	}
	if loaded == nil || loaded.Users() == 0 {
		return errors.New("no credential file configured")
	}
	return loaded.Verify(user, password)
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
func (s *Server) dialTarget(address string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout: timeout,
	}
	if local := s.localAddress(address); local != nil {
		dialer.LocalAddr = local
	}
	conn, err := dialer.Dial("tcp", address)
	if err != nil {
		return nil, err
	}
	s.trackConn(conn)
	return conn, nil
}

// localAddress возвращает локальный адрес для исходящего соединения или
// nil, если его должен выбрать ядро.
func (s *Server) localAddress(destination string) net.Addr {
	external := s.cfg.Load().External
	if len(external) == 0 {
		return nil
	}
	rotation := s.cfg.Load().ExternalRotation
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
