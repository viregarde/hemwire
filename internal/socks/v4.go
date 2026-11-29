package socks

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Version4 — байт версии протокола SOCKS4.
const Version4 = 0x04

// Байты команд протокола SOCKS4.
const (
	cmd4Connect = 0x01
	cmd4Bind    = 0x02
)

// ReadRequest4 читает запрос SOCKS4 или SOCKS4a.
//
// Запрос SOCKS4a содержит имя узла после имени пользователя, которое
// завершается нулевым байтом. В этом случае возвращаемый запрос содержит
// доменное имя и не содержит адреса.
func ReadRequest4(r *bufio.Reader) (*Request, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != Version4 {
		return nil, malformedf("unexpected version %d, want 4", header[0])
	}

	var cmd Command
	switch header[1] {
	case cmd4Connect:
		cmd = CmdConnect
	case cmd4Bind:
		cmd = CmdBind
	default:
		// Клиент должен получить отказ с кодом 91.
		return nil, fmt.Errorf("%w: %d", ErrCommandNotSupported, header[1])
	}

	req := &Request{Version: V4, Command: cmd}
	req.Target.Port = binary.BigEndian.Uint16(header[2:4])

	// Адрес следует за портом. Запрос SOCKS4a использует адрес
	// 0.0.0.x с ненулевым последним октетом и содержит имя узла после
	// имени пользователя.
	addrBytes := header[4:8]
	is4a := addrBytes[0] == 0 && addrBytes[1] == 0 && addrBytes[2] == 0 && addrBytes[3] != 0

	// Имя пользователя завершается нулевым байтом.
	user, err := readNullTerminated(r)
	if err != nil {
		return nil, err
	}
	req.User = user
	if is4a {
		domain, err := readNullTerminated(r)
		if err != nil {
			return nil, err
		}
		if domain == "" {
			return nil, malformedf("empty host name")
		}
		req.Version = V4a
		req.Target.Domain = domain
		return req, nil
	}

	addr, _ := netip.AddrFromSlice(addrBytes)
	req.Target.Addr = addr.Unmap()
	return req, nil
}

// readNullTerminated читает строку, завершающуюся нулём.
func readNullTerminated(r *bufio.Reader) (string, error) {
	var out []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(out), nil
		}
		out = append(out, b)
		if len(out) > 255 {
			return "", malformedf("string too long")
		}
	}
}

// WriteReply4 отправляет ответ протокола SOCKS4.
//
// Ответ содержит адрес локального конца соединения, как того требует
// протокол. Формат ответа допускает только адрес IPv4, поэтому ответ с
// настоящим IPv6-адресом отправляется как отказ: сообщить клиенту IPv6
// невозможно, а аварийно завершать сервер недопустимо.
func WriteReply4(w io.Writer, reply Reply, bound netip.AddrPort) error {
	// Спецификация SOCKS4 определяет коды: 90 — запрос разрешён, 91 —
	// запрос отклонён или не выполнен, 92 — сервер не смог обратиться к
	// службе ident клиента, 93 — клиент и ident сообщили разные
	// идентификаторы.
	//
	// Служба ident не используется, поэтому коды 92 и 93 не применяются:
	// любой отказ и любая неудача обозначаются кодом 91.
	status := byte(91)
	if reply == RepSuccess {
		status = 90
	}

	// Адрес локального конца соединения. Если это не IPv4, отправляется
	// отказ: иначе клиент получил бы неверные сведения о соединении.
	addr := bound.Addr().Unmap()
	if !addr.IsValid() || !addr.Is4() {
		status = 91
		addr = netip.IPv4Unspecified()
	}

	buf := make([]byte, 0, 8)
	buf = append(buf, 0x00, status)

	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, bound.Port())
	buf = append(buf, port...)

	v4 := addr.As4()
	buf = append(buf, v4[:]...)

	_, err := w.Write(buf)
	return err
}

// Domain4a извлекает имя узла из запроса SOCKS4a.
func Domain4a(req *Request) string {
	return strings.ToLower(req.Target.Domain)
}
