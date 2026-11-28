// Пакет socks реализует версии 4, 4a и 5 протокола SOCKS.
//
// Пакет отвечает за сетевой формат протокола. Решения о допустимости
// запросов принимает пакет сервера, использующий определённые здесь типы.
package socks

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// Version — версия протокола SOCKS.
type Version int

const (
	// V4 — SOCKS версии 4.
	V4 Version = 4
	// V4a — SOCKS версии 4 с поддержкой доменных имён.
	V4a Version = 4
	// V5 — SOCKS версии 5.
	V5 Version = 5
)

// Command — команда протокола SOCKS.
type Command int

const (
	// CmdConnect — команда CONNECT.
	CmdConnect Command = 1
	// CmdBind — команда BIND.
	CmdBind Command = 2
	// CmdUDPAssociate — команда UDP ASSOCIATE.
	CmdUDPAssociate Command = 3
)

// String возвращает название команды.
func (c Command) String() string {
	switch c {
	case CmdConnect:
		return "connect"
	case CmdBind:
		return "bind"
	case CmdUDPAssociate:
		return "udp associate"
	default:
		return "unknown"
	}
}

// Reply — код ответа протокола SOCKS.
type Reply int

const (
	// RepSuccess — запрос выполнен успешно.
	RepSuccess Reply = 0
	// RepFailure — общая ошибка.
	RepFailure Reply = 1
	// RepNotAllowed — запрос запрещён правилами.
	RepNotAllowed Reply = 2
	// RepNetworkUnreachable — сеть недостижима.
	RepNetworkUnreachable Reply = 3
	// RepHostUnreachable — узел недостижим.
	RepHostUnreachable Reply = 4
	// RepConnectionRefused — в соединении отказано.
	RepConnectionRefused Reply = 5
	// RepTTLExpired — истёк срок жизни пакета.
	RepTTLExpired Reply = 6
	// RepCommandNotSupported — команда не поддерживается.
	RepCommandNotSupported Reply = 7
	// RepAddressNotSupported — тип адреса не поддерживается.
	RepAddressNotSupported Reply = 8
)

// String возвращает краткое описание ответа.
func (r Reply) String() string {
	switch r {
	case RepSuccess:
		return "succeeded"
	case RepFailure:
		return "general failure"
	case RepNotAllowed:
		return "connection not allowed by ruleset"
	case RepNetworkUnreachable:
		return "network unreachable"
	case RepHostUnreachable:
		return "host unreachable"
	case RepConnectionRefused:
		return "connection refused"
	case RepTTLExpired:
		return "TTL expired"
	case RepCommandNotSupported:
		return "command not supported"
	case RepAddressNotSupported:
		return "address type not supported"
	default:
		return "unknown"
	}
}

// AddressType — тип адреса в запросе SOCKS5.
type AddressType int

const (
	// AtypIPv4 — адрес IPv4.
	AtypIPv4 AddressType = 1
	// AtypDomain — доменное имя.
	AtypDomain AddressType = 3
	// AtypIPv6 — адрес IPv6.
	AtypIPv6 AddressType = 4
)

// AuthMethod — метод аутентификации SOCKS5.
type AuthMethod byte

const (
	// AuthNone — аутентификация не требуется.
	AuthNone AuthMethod = 0x00
	// AuthUsername — метод с именем пользователя и паролем из RFC 1929.
	AuthUsername AuthMethod = 0x02
	// AuthNoAcceptable — отправляется, когда ни один метод не подходит.
	AuthNoAcceptable AuthMethod = 0xff
)

// String возвращает название метода аутентификации.
func (m AuthMethod) String() string {
	switch m {
	case AuthNone:
		return "none"
	case AuthUsername:
		return "username"
	case AuthNoAcceptable:
		return "no acceptable methods"
	default:
		return "unknown"
	}
}

// Target — назначение запроса SOCKS.
//
// Запрос содержит либо IP-адрес, либо доменное имя. Если присутствует
// доменное имя, поле Addr недопустимо.
type Target struct {
	// Addr — адрес назначения.
	Addr netip.Addr
	// Domain — имя узла назначения, если оно задано.
	Domain string
	// Port — порт назначения.
	Port uint16
}

// Host возвращает имя узла назначения в виде строки.
func (t Target) Host() string {
	if t.Domain != "" {
		return t.Domain
	}
	if t.Addr.IsValid() {
		return t.Addr.String()
	}
	return ""
}

// String возвращает назначение в виде пары «адрес и порт».
// String возвращает назначение в виде строки.
//
// Для назначения, заданного именем узла, выводится имя: адрес неизвестен
// до разрешения имени.
func (t Target) String() string {
	if t.Domain != "" {
		return net.JoinHostPort(t.Domain, strconv.Itoa(int(t.Port)))
	}
	return netip.AddrPortFrom(t.Addr, t.Port).String()
}

// Request — разобранный запрос SOCKS.
type Request struct {
	// Version — версия протокола, в которой отправлен запрос.
	Version Version
	// Command — команда запроса.
	Command Command
	// Target — назначение запроса.
	Target Target
	// User — имя пользователя, переданное клиентом, если оно было.
	User string
}

// ErrMalformed возвращается, когда сообщение не соответствует протоколу.
var ErrMalformed = errors.New("malformed SOCKS message")

// ErrCommandNotSupported — команда запроса не поддерживается сервером.
//
// Ошибка позволяет отправить клиенту ответ с кодом 0x07.
var ErrCommandNotSupported = errors.New("command not supported")

// ErrAddressNotSupported — тип адреса в запросе не поддерживается сервером.
//
// Ошибка позволяет отправить клиенту ответ с кодом 0x08.
var ErrAddressNotSupported = errors.New("address type not supported")

// malformedf форматирует ошибку о некорректном сообщении.
func malformedf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// portString форматирует порт для использования в сообщениях об ошибках.
func portString(port uint16) string {
	return strconv.Itoa(int(port))
}
