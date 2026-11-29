package socks

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// MaxUsernameLength — максимальная длина имени пользователя в методе
// аутентификации с именем пользователя и паролем.
const MaxUsernameLength = 255

// MaxPasswordLength — максимальная длина пароля в методе аутентификации с
// именем пользователя и паролем.
const MaxPasswordLength = 255

// MaxDomainLength — максимальная длина имени узла в запросе.
const MaxDomainLength = 255

// Version5 — байт версии протокола SOCKS5.
const Version5 = 0x05

// ReadGreeting читает приветствие SOCKS5 и возвращает методы, которые
// предлагает клиент.
func ReadGreeting(r *bufio.Reader) ([]AuthMethod, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != Version5 {
		return nil, malformedf("unexpected version %d, want 5", header[0])
	}
	count := int(header[1])
	if count == 0 {
		return nil, malformedf("greeting without methods")
	}
	methods := make([]byte, count)
	if _, err := io.ReadFull(r, methods); err != nil {
		return nil, err
	}
	out := make([]AuthMethod, 0, count)
	for _, m := range methods {
		out = append(out, AuthMethod(m))
	}
	return out, nil
}

// WriteMethodSelection отправляет выбранный метод аутентификации.
func WriteMethodSelection(w io.Writer, method AuthMethod) error {
	_, err := w.Write([]byte{Version5, byte(method)})
	return err
}

// ReadUsernamePassword читает сообщение аутентификации с именем пользователя
// и паролем по RFC 1929.
func ReadUsernamePassword(r *bufio.Reader) (string, string, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return "", "", err
	}
	if header[0] != 0x01 {
		return "", "", malformedf("unexpected authentication version %d, want 1", header[0])
	}
	userLen := int(header[1])
	if userLen == 0 {
		return "", "", malformedf("empty user name")
	}
	user := make([]byte, userLen)
	if _, err := io.ReadFull(r, user); err != nil {
		return "", "", err
	}
	passHeader := make([]byte, 1)
	if _, err := io.ReadFull(r, passHeader); err != nil {
		return "", "", err
	}
	passLen := int(passHeader[0])
	pass := make([]byte, passLen)
	if _, err := io.ReadFull(r, pass); err != nil {
		return "", "", err
	}
	return string(user), string(pass), nil
}

// WriteUsernamePasswordStatus отправляет результат аутентификации с именем
// пользователя и паролем.
func WriteUsernamePasswordStatus(w io.Writer, success bool) error {
	status := byte(0x00)
	if !success {
		status = 0x01
	}
	_, err := w.Write([]byte{0x01, status})
	return err
}

// Flush отправляет буферизованные данные соединения в сеть.
//
// Соединения сервера не буферизуются, но функция гарантирует, что ответ
// дойдёт до клиента до закрытия соединения.
func Flush(w io.Writer) error {
	if f, ok := w.(interface{ Flush() error }); ok {
		return f.Flush()
	}
	if c, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	}
	return nil
}

// ReadRequest читает запрос SOCKS5.
func ReadRequest(r *bufio.Reader) (*Request, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != Version5 {
		return nil, malformedf("unexpected version %d, want 5", header[0])
	}
	req := &Request{Version: V5, Command: Command(header[1])}
	if req.Command != CmdConnect && req.Command != CmdBind && req.Command != CmdUDPAssociate {
		// Клиент должен получить ответ с кодом 0x07.
		return nil, fmt.Errorf("%w: %d", ErrCommandNotSupported, header[1])
	}
	if header[2] != 0x00 {
		return nil, malformedf("unexpected reserved byte %d, want 0", header[2])
	}

	target, err := readAddress(r, AddressType(header[3]))
	if err != nil {
		return nil, err
	}
	req.Target = target
	return req, nil
}

// readAddress читает адрес заданного типа.
func readAddress(r *bufio.Reader, atyp AddressType) (Target, error) {
	var target Target
	switch atyp {
	case AtypIPv4:
		buf := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return target, err
		}
		addr, _ := netip.AddrFromSlice(buf)
		target.Addr = addr.Unmap()
	case AtypIPv6:
		buf := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(r, buf); err != nil {
			return target, err
		}
		addr, _ := netip.AddrFromSlice(buf)
		// IPv4-mapped адрес обозначает то же назначение, что и IPv4-адрес:
		// приведение к каноническому виду нужно и для проверок доступа,
		// и для установления соединения.
		target.Addr = addr.Unmap()
	case AtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return target, err
		}
		if lenBuf[0] == 0 {
			return target, malformedf("empty host name")
		}
		name := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return target, err
		}
		target.Domain = string(name)
	default:
		// Клиент должен получить ответ с кодом 0x08.
		return target, fmt.Errorf("%w: %d", ErrAddressNotSupported, atyp)
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, portBuf); err != nil {
		return target, err
	}
	target.Port = binary.BigEndian.Uint16(portBuf)
	return target, nil
}

// WriteReply отправляет ответ протокола SOCKS5.
//
// Адрес в ответе описывает локальный конец установленного соединения, как
// того требует протокол.
func WriteReply(w io.Writer, reply Reply, bound netip.AddrPort) error {
	buf := make([]byte, 0, 22)
	buf = append(buf, Version5, byte(reply), 0x00)

	// Адрес приводится к каноническому виду: IPv4-mapped адрес IPv6
	// сообщается клиенту как обычный IPv4-адрес.
	addr := bound.Addr().Unmap()
	switch {
	case !addr.IsValid():
		buf = append(buf, byte(AtypIPv4), 0, 0, 0, 0)
	case addr.Is4():
		buf = append(buf, byte(AtypIPv4))
		v4 := addr.As4()
		buf = append(buf, v4[:]...)
	default:
		buf = append(buf, byte(AtypIPv6))
		v6 := addr.As16()
		buf = append(buf, v6[:]...)
	}
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, bound.Port())
	buf = append(buf, port...)

	_, err := w.Write(buf)
	return err
}

// FormatTarget возвращает текстовую форму адреса назначения.
func FormatTarget(target Target) string {
	if target.Domain != "" {
		return target.Domain
	}
	return target.Addr.String()
}

// NormalizeDomain переводит доменное имя в нижний регистр и убирает
// завершающую точку.
func NormalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}
