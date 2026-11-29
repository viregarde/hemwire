package socks

import (
	"bufio"
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestReadGreeting(t *testing.T) {
	data := []byte{0x05, 0x02, 0x00, 0x02}
	methods, err := ReadGreeting(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}
	if len(methods) != 2 || methods[0] != AuthNone || methods[1] != AuthUsername {
		t.Errorf("methods = %v, want [none username]", methods)
	}
}

func TestReadGreetingBadVersion(t *testing.T) {
	if _, err := ReadGreeting(bufio.NewReader(bytes.NewReader([]byte{0x04, 0x01, 0x00}))); err == nil {
		t.Error("expected error for wrong version")
	}
}

func TestReadGreetingNoMethods(t *testing.T) {
	if _, err := ReadGreeting(bufio.NewReader(bytes.NewReader([]byte{0x05, 0x00}))); err == nil {
		t.Error("expected error for empty method list")
	}
}

func TestReadUsernamePassword(t *testing.T) {
	data := []byte{0x01, 0x05, 'a', 'l', 'i', 'c', 'e', 0x05, 'p', 'a', 's', 's', 'w'}
	user, pass, err := ReadUsernamePassword(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadUsernamePassword: %v", err)
	}
	if user != "alice" {
		t.Errorf("user = %q, want alice", user)
	}
	if pass != "passw" {
		t.Errorf("password = %q, want passw", pass)
	}
}

func TestReadRequestIPv4(t *testing.T) {
	data := []byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50}
	req, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if req.Command != CmdConnect {
		t.Errorf("command = %v, want connect", req.Command)
	}
	if req.Target.Addr.String() != "93.184.216.34" {
		t.Errorf("address = %v", req.Target.Addr)
	}
	if req.Target.Port != 80 {
		t.Errorf("port = %d, want 80", req.Target.Port)
	}
}

func TestReadRequestDomain(t *testing.T) {
	data := append([]byte{0x05, 0x01, 0x00, 0x03, 11}, []byte("example.com")...)
	data = append(data, 0x01, 0xbb)
	req, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if req.Target.Domain != "example.com" {
		t.Errorf("domain = %q, want example.com", req.Target.Domain)
	}
	if req.Target.Port != 443 {
		t.Errorf("port = %d, want 443", req.Target.Port)
	}
}

func TestReadRequestIPv6(t *testing.T) {
	data := []byte{0x05, 0x01, 0x00, 0x04}
	data = append(data, netip.MustParseAddr("2001:db8::1").AsSlice()...)
	data = append(data, 0x1f, 0x90)
	req, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if req.Target.Addr.String() != "2001:db8::1" {
		t.Errorf("address = %v", req.Target.Addr)
	}
	if req.Target.Port != 8080 {
		t.Errorf("port = %d, want 8080", req.Target.Port)
	}
}

// TestReadRequestIPv6Mapped проверяет, что IPv4-mapped адрес IPv6 приводится
// к каноническому виду IPv4.
//
// Сетевой стек устанавливает соединение с IPv4-назначением, поэтому
// проверки доступа должны видеть тот же адрес, что и соединение.
func TestReadRequestIPv6Mapped(t *testing.T) {
	data := []byte{0x05, 0x01, 0x00, 0x04}
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	data = append(data, mapped[:]...)
	data = append(data, 0x1f, 0x90)
	req, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if !req.Target.Addr.Is4() {
		t.Errorf("address = %v, want an IPv4 address", req.Target.Addr)
	}
	if req.Target.Addr.String() != "127.0.0.1" {
		t.Errorf("address = %v, want 127.0.0.1", req.Target.Addr)
	}
}

func TestReadRequestUnknownCommand(t *testing.T) {
	data := []byte{0x05, 0x09, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	_, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err == nil {
		t.Fatal("expected error for unknown command")
	}
	// Ошибка должна указывать, что команда не поддерживается: клиент
	// получает ответ с кодом 0x07.
	if !errors.Is(err, ErrCommandNotSupported) {
		t.Errorf("error = %q, want it to report an unsupported command", err)
	}
}

func TestReadRequestUnknownAddressType(t *testing.T) {
	data := []byte{0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0}
	_, err := ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err == nil {
		t.Fatal("expected error for unknown address type")
	}
	// Ошибка должна указывать, что тип адреса не поддерживается: клиент
	// получает ответ с кодом 0x08.
	if !errors.Is(err, ErrAddressNotSupported) {
		t.Errorf("error = %q, want it to report an unsupported address type", err)
	}
}

func TestReadRequest4UnknownCommand(t *testing.T) {
	data := []byte{0x04, 0x09, 0x00, 0x50, 0, 0, 0, 0, 0}
	_, err := ReadRequest4(bufio.NewReader(bytes.NewReader(data)))
	if err == nil {
		t.Fatal("expected error for unknown command")
	}
	if !errors.Is(err, ErrCommandNotSupported) {
		t.Errorf("error = %q, want it to report an unsupported command", err)
	}
}

func TestWriteReply(t *testing.T) {
	var buf bytes.Buffer
	bound := netip.MustParseAddrPort("127.0.0.1:1080")
	if err := WriteReply(&buf, RepSuccess, bound); err != nil {
		t.Fatalf("WriteReply: %v", err)
	}
	want := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("reply = % x, want % x", buf.Bytes(), want)
	}
}

func TestReadRequest4(t *testing.T) {
	// Адрес следует за портом и предшествует имени пользователя.
	data := []byte{0x04, 0x01, 0x00, 0x50, 93, 184, 216, 34, 0}
	req, err := ReadRequest4(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest4: %v", err)
	}
	if req.Command != CmdConnect {
		t.Errorf("command = %v, want connect", req.Command)
	}
	if req.Target.Addr.String() != "93.184.216.34" {
		t.Errorf("address = %v", req.Target.Addr)
	}
	if req.Target.Port != 80 {
		t.Errorf("port = %d, want 80", req.Target.Port)
	}
}

func TestReadRequest4a(t *testing.T) {
	// Запрос SOCKS4a использует адрес 0.0.0.x и содержит имя узла после
	// имени пользователя.
	data := []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0}
	data = append(data, []byte("example.com")...)
	data = append(data, 0)
	req, err := ReadRequest4(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest4: %v", err)
	}
	if req.Version != V4a {
		t.Errorf("version = %v, want 4a", req.Version)
	}
	if req.Target.Domain != "example.com" {
		t.Errorf("domain = %q, want example.com", req.Target.Domain)
	}
	if req.Target.Port != 80 {
		t.Errorf("port = %d, want 80", req.Target.Port)
	}
}

func TestReadRequest4WithUser(t *testing.T) {
	data := []byte{0x04, 0x01, 0x00, 0x50, 93, 184, 216, 34}
	data = append(data, []byte("alice")...)
	data = append(data, 0)
	req, err := ReadRequest4(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatalf("ReadRequest4: %v", err)
	}
	if req.User != "alice" {
		t.Errorf("user = %q, want alice", req.User)
	}
}

func TestWriteReply4(t *testing.T) {
	var buf bytes.Buffer
	bound := netip.MustParseAddrPort("127.0.0.1:1080")
	if err := WriteReply4(&buf, RepSuccess, bound); err != nil {
		t.Fatalf("WriteReply4: %v", err)
	}
	want := []byte{0x00, 90, 0x04, 0x38, 127, 0, 0, 1}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("reply = % x, want % x", buf.Bytes(), want)
	}
}

func TestWriteReply4Codes(t *testing.T) {
	bound := netip.MustParseAddrPort("127.0.0.1:1080")

	// Успешный ответ обозначается кодом 90.
	var buf bytes.Buffer
	if err := WriteReply4(&buf, RepSuccess, bound); err != nil {
		t.Fatalf("WriteReply4: %v", err)
	}
	if got := buf.Bytes()[1]; got != 90 {
		t.Errorf("code = %d, want 90", got)
	}

	// Любой отказ и любая неудача обозначаются кодом 91: коды 92 и 93
	// зарезервированы за отказами, связанными со службой ident.
	for _, reply := range []Reply{
		RepFailure,
		RepNotAllowed,
		RepConnectionRefused,
		RepNetworkUnreachable,
		RepHostUnreachable,
		RepCommandNotSupported,
		RepAddressNotSupported,
	} {
		buf.Reset()
		if err := WriteReply4(&buf, reply, bound); err != nil {
			t.Fatalf("WriteReply4: %v", err)
		}
		if got := buf.Bytes()[1]; got != 91 {
			t.Errorf("reply %v: code = %d, want 91", reply, got)
		}
	}
}

// TestWriteReply4AddressFamilies проверяет, что ответ SOCKS4 не вызывает
// панику при любом входном адресе.
//
// Формат ответа SOCKS4 допускает только адрес IPv4, поэтому настоящий
// IPv6-адрес нельзя передать клиенту. Такой ответ должен быть отказом,
// а не аварийным завершением процесса.
func TestWriteReply4AddressFamilies(t *testing.T) {
	cases := []struct {
		name  string
		bound netip.AddrPort
	}{
		{"ipv4", netip.MustParseAddrPort("127.0.0.1:1080")},
		{"mapped ipv4", netip.MustParseAddrPort("[::ffff:127.0.0.1]:1080")},
		{"ipv6", netip.MustParseAddrPort("[::1]:1080")},
		{"invalid", netip.AddrPort{}},
		{"ipv4 unspecified", netip.MustParseAddrPort("0.0.0.0:1080")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			// Паника в WriteReply4 недопустима: она завершает весь сервер.
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("WriteReply4 panicked: %v", r)
				}
			}()
			if err := WriteReply4(&buf, RepSuccess, tc.bound); err != nil {
				t.Fatalf("WriteReply4: %v", err)
			}
			if got := buf.Len(); got != 8 {
				t.Fatalf("reply length = %d, want 8", got)
			}
			if got := buf.Bytes()[1]; got != 90 && got != 91 {
				t.Errorf("code = %d, want 90 or 91", got)
			}
		})
	}
}

// TestWriteReply4IPv6IsRefused проверяет, что ответ с настоящим IPv6-адресом
// не выдаётся за успешный: клиент не может узнать адрес назначения.
func TestWriteReply4IPv6IsRefused(t *testing.T) {
	var buf bytes.Buffer
	bound := netip.MustParseAddrPort("[2001:db8::1]:1080")
	if err := WriteReply4(&buf, RepSuccess, bound); err != nil {
		t.Fatalf("WriteReply4: %v", err)
	}
	if got := buf.Bytes()[1]; got != 91 {
		t.Errorf("code = %d, want 91", got)
	}
}

func TestParseUDPRequest(t *testing.T) {
	data := []byte{0, 0, 0, 1, 93, 184, 216, 34, 0x00, 0x50}
	data = append(data, []byte("payload")...)
	req, err := ParseUDPRequest(data)
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if req.Dst.String() != "93.184.216.34:80" {
		t.Errorf("destination = %v", req.Dst)
	}
	if string(req.Data) != "payload" {
		t.Errorf("payload = %q", req.Data)
	}
}

// TestParseUDPRequestIPv6Mapped проверяет, что IPv4-mapped адрес IPv6 в
// запросе UDP приводится к каноническому виду IPv4.
//
// Ключи сокетов назначений строятся по адресу, поэтому разные записи
// одного и того же адреса должны приводить к одному сокету.
func TestParseUDPRequestIPv6Mapped(t *testing.T) {
	data := []byte{0, 0, 0, 4}
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	data = append(data, mapped[:]...)
	data = append(data, 0x00, 0x50)
	req, err := ParseUDPRequest(data)
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if !req.Dst.Addr().Is4() {
		t.Errorf("address = %v, want an IPv4 address", req.Dst.Addr())
	}
	if req.Dst.Addr().String() != "127.0.0.1" {
		t.Errorf("address = %v, want 127.0.0.1", req.Dst.Addr())
	}
}

func TestShortDomainDatagrams(t *testing.T) {
	for n := 0; n <= 2; n++ {
		packet := append([]byte{0, 0, 0, 3, 1, 'X', 0, 53}, make([]byte, n)...)
		r, err := ParseUDPRequest(packet)
		if err != nil || r.DstDomain != "x" || len(r.Data) != n {
			t.Fatalf("size %d: %v %v", n, r, err)
		}
		packet[1] = 1
		if _, err := ParseUDPRequest(packet); err == nil {
			t.Fatal("accepted reserved bytes")
		}
	}
}

func TestParseUDPRequestFragmented(t *testing.T) {
	// Фрагмент с номером один разбирается: номер сохраняется.
	data := []byte{0, 0, 1, 1, 93, 184, 216, 34, 0x00, 0x50}
	req, err := ParseUDPRequest(data)
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if req.Frag != 1 {
		t.Errorf("Frag = %d, want 1", req.Frag)
	}
}

func TestParseUDPRequestFragEnd(t *testing.T) {
	// Последний фрагмент помечен старшим битом.
	data := []byte{0, 0, 0x81, 1, 93, 184, 216, 34, 0x00, 0x50}
	req, err := ParseUDPRequest(data)
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if req.Frag != 0x81 {
		t.Errorf("Frag = %d, want 129", req.Frag)
	}
}

func TestParseUDPRequestFragInvalid(t *testing.T) {
	// Старший бит означает конец последовательности, поэтому номер всегда
	// помещается в семь битов и лежит в пределах от 1 до 127. Значение с
	// признаком конца и нулевым номером недопустимо.
	data := []byte{0, 0, 0x80, 1, 93, 184, 216, 34, 0x00, 0x50}
	if _, err := ParseUDPRequest(data); err == nil {
		t.Fatal("accepted invalid fragment")
	}
}

func TestBuildAndParseUDPRequest(t *testing.T) {
	dst := netip.MustParseAddrPort("[2001:db8::1]:53")
	built := BuildUDPRequest(dst, []byte("hello"))
	req, err := ParseUDPRequest(built)
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if req.Dst != dst {
		t.Errorf("destination = %v, want %v", req.Dst, dst)
	}
	if string(req.Data) != "hello" {
		t.Errorf("payload = %q, want hello", req.Data)
	}
}
