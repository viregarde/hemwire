package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
)

// testServer запускает сервер с указанной конфигурацией.
func testServer(t *testing.T, cfg *config.Config) (*Server, string) {
	t.Helper()
	return testServerWithLogger(t, cfg, logging.NewDiscard())
}

// testServerWithLogger запускает сервер с указанной конфигурацией и
// журналом.
func testServerWithLogger(t *testing.T, cfg *config.Config, logger *logging.Logger) (*Server, string) {
	t.Helper()
	srv, err := New(Options{Config: cfg, Logger: logger, Workers: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return srv, srv.listeners.listeners[0].Addr().String()
}

// echoServer запускает сервер, возвращающий всё полученное.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// defaultConfig возвращает конфигурацию, разрешающую всё.
func defaultConfig() *config.Config {
	cfg := config.Default()
	cfg.Listen = []config.ListenAddress{{Address: "127.0.0.1", Port: 0}}
	cfg.ClientRules = []*config.Rule{
		{Type: config.ClientRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	return cfg
}

func TestServerConnectV5(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)

	// Приветствие с методом «без аутентификации».
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("method selection = % x, want 05 00", reply)
	}

	// Запрос CONNECT.
	host, portStr, _ := net.SplitHostPort(target)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, net.ParseIP(host).To4()...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	// Читаем адрес, указанный в ответе.
	switch head[3] {
	case 0x01:
		io.ReadFull(reader, make([]byte, 6))
	case 0x04:
		io.ReadFull(reader, make([]byte, 18))
	case 0x03:
		lenBuf := make([]byte, 1)
		io.ReadFull(reader, lenBuf)
		io.ReadFull(reader, make([]byte, int(lenBuf[0])+2))
	}

	// Данные должны быть перенаправлены.
	if _, err := conn.Write([]byte("hello proxy")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf) != "hello proxy" {
		t.Errorf("read %q, want %q", buf, "hello proxy")
	}
}

func TestServerConnectV5Domain(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	io.ReadFull(reader, make([]byte, 2))

	// Запрос для «localhost».
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	request = append(request, host...)
	request = append(request, byte(port>>8), byte(port))
	conn.Write(request)

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	switch head[3] {
	case 0x01:
		io.ReadFull(reader, make([]byte, 6))
	case 0x04:
		io.ReadFull(reader, make([]byte, 18))
	case 0x03:
		lenBuf := make([]byte, 1)
		io.ReadFull(reader, lenBuf)
		io.ReadFull(reader, make([]byte, int(lenBuf[0])+2))
	}

	conn.Write([]byte("domain"))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf) != "domain" {
		t.Errorf("read %q, want domain", buf)
	}
}

func TestServerConnectV4(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)

	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// Запрос CONNECT протокола SOCKS4.
	request := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	request = append(request, net.ParseIP(host).To4()...)
	request = append(request, 0x00) // empty user name
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 90 {
		t.Fatalf("reply code = %d, want 90", reply[1])
	}

	conn.Write([]byte("socks4"))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf) != "socks4" {
		t.Errorf("read %q, want socks4", buf)
	}
}

func TestSOCKS4RequiresGlobalNone(t *testing.T) {
	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	srv, proxy := testServer(t, cfg)
	resolver := &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	srv.resolver = resolver
	for _, cmd := range []socks.Command{socks.CmdConnect, socks.CmdBind} {
		conn, err := net.Dial("tcp", proxy)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		req := append([]byte{4, byte(cmd), 0, 80, 0, 0, 0, 1, 0}, "target.example\x00"...)
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}
		var reply [8]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 91 {
			t.Fatalf("%s: reply %v, err %v", cmd, reply, err)
		}
	}
	srv.Close()
	if resolver.calls != 0 {
		t.Fatalf("denied requests performed %d DNS lookups", resolver.calls)
	}
}

func TestServerConnectV4a(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)

	_, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// Запрос CONNECT протокола SOCKS4a с именем узла.
	request := []byte{0x04, 0x01, byte(port >> 8), byte(port), 0, 0, 0, 1}
	request = append(request, 0x00) // empty user name
	request = append(request, []byte("localhost")...)
	request = append(request, 0x00)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 90 {
		t.Fatalf("reply code = %d, want 90", reply[1])
	}

	conn.Write([]byte("socks4a"))
	buf := make([]byte, 7)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf) != "socks4a" {
		t.Errorf("read %q, want socks4a", buf)
	}
}

// staticResolver — преобразователь имён с заданными адресами.
//
// Он позволяет проверять поведение сервера без обращения к внешнему DNS.
type staticResolver struct {
	// mu защищает calls: дедупликация допускает конкурентные вызовы.
	mu sync.Mutex
	// addrs — адреса, возвращаемые для любого имени.
	addrs []netip.Addr
	// err — ошибка, возвращаемая вместо адресов.
	err error
	// calls — число обращений к преобразователю.
	calls int
}

// LookupIP возвращает заданные адреса.
func (r *staticResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs, nil
}

// Calls возвращает число обращений к преобразователю.
func (r *staticResolver) Calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// TestServerConnectV4aIPv6OnlyTarget проверяет, что запрос SOCKS4a с
// назначением, у которого нет адресов IPv4, отклоняется, а сервер
// продолжает работать.
//
// Формат SOCKS4 не позволяет сообщить клиенту адрес IPv6, поэтому
// соединение с таким назначением невозможно. Раньше сервер падал с
// «As4 called on IPv6 address» и завершался вместе с процессом.
func TestServerConnectV4aIPv6OnlyTarget(t *testing.T) {
	cfg := defaultConfig()
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("::1")}}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Запрос CONNECT протокола SOCKS4a с именем узла.
	request := []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00}
	request = append(request, []byte("ipv6-only.example")...)
	request = append(request, 0x00)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 91 {
		t.Errorf("reply code = %d, want 91", reply[1])
	}

	// Сервер должен продолжить принимать соединения.
	if _, err := net.Dial("tcp", proxyAddr); err != nil {
		t.Errorf("the server stopped accepting connections: %v", err)
	}
}

// TestServerConnectV4aMixedTarget проверяет, что при смешанном ответе DNS
// SOCKS4a использует только адреса IPv4.
//
// Назначение IPv6 в SOCKS4 недоступно, но IPv4-адрес из того же ответа
// использовать можно.
func TestServerConnectV4aMixedTarget(t *testing.T) {
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	cfg := defaultConfig()
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("127.0.0.1"),
	}}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	request := []byte{0x04, 0x01, byte(port >> 8), byte(port), 0, 0, 0, 1, 0x00}
	request = append(request, []byte("mixed.example")...)
	request = append(request, 0x00)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 90 {
		t.Fatalf("reply code = %d, want 90", reply[1])
	}

	// Соединение должно работать через адрес IPv4.
	if _, err := conn.Write([]byte("socks4a")); err != nil {
		t.Fatalf("Write payload: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read payload: %v", err)
	}
	if string(buf) != "socks4a" {
		t.Errorf("read %q, want socks4a", buf)
	}
}

// TestServerConnectV4aIPv6TargetSurvives проверяет, что запрос SOCKS4a с
// назначением IPv6 не завершает процесс сервера.
//
// Сценарий выполняется в дочернем процессе: паника в обработчике запроса
// завершила бы весь набор тестов вместе с остальными проверками.
//
// Раньше сервер устанавливал соединение с IPv6-назначением и падал с
// «As4 called on IPv6 address» при формировании ответа SOCKS4.
func TestServerConnectV4aIPv6TargetSurvives(t *testing.T) {
	if os.Getenv("HEMWIRE_SOCKS4A_IPV6_HELPER") == "1" {
		socks4aIPv6Scenario(t)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestServerConnectV4aIPv6TargetSurvives", "-test.v")
	cmd.Env = append(os.Environ(), "HEMWIRE_SOCKS4A_IPV6_HELPER=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte(socks4aIPv6SkipMarker)) {
		t.Skipf("IPv6 is not supported: %s", bytes.TrimSpace(out))
	}
	if err != nil {
		t.Fatalf("the server process died: %v\n%s", err, out)
	}
}

// socks4aIPv6SkipMarker помечает дочерний процесс, в котором сценарий
// невозможен из-за отсутствия поддержки IPv6.
const socks4aIPv6SkipMarker = "HEMWIRE_SOCKS4A_IPV6_SKIP"

// socks4aIPv6Scenario выполняет запрос SOCKS4a с IPv6-назначением.
//
// Назначение выбирается так, чтобы соединение могло установиться: старый
// сервер падал именно после успешного подключения к адресу IPv6.
func socks4aIPv6Scenario(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Logf("%s: %v", socks4aIPv6SkipMarker, err)
		return
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	cfg := defaultConfig()
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("::1")}}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	request := []byte{0x04, 0x01, byte(port >> 8), byte(port), 0, 0, 0, 1, 0x00}
	request = append(request, []byte("ipv6-only.example")...)
	request = append(request, 0x00)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 91 {
		t.Errorf("reply code = %d, want 91", reply[1])
	}

	// Сервер должен продолжить принимать соединения.
	if _, err := net.Dial("tcp", proxyAddr); err != nil {
		t.Errorf("the server stopped accepting connections: %v", err)
	}
}

// TestServerMappedIPv6BlockedByRule проверяет, что IPv4-mapped адрес IPv6
// проверяется по тем же правилам, что и обычный IPv4-адрес.
//
// Сетевой стек устанавливает соединение с IPv4-назначением, поэтому
// запрет «127.0.0.0/8» должен действовать и на «::ffff:127.0.0.1».
func TestServerMappedIPv6BlockedByRule(t *testing.T) {
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	network, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Запрос CONNECT с адресом назначения в форме IPv4-mapped IPv6.
	request := []byte{0x05, 0x01, 0x00, 0x04}
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	request = append(request, mapped[:]...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", head[1], socks.RepNotAllowed)
	}
}

// TestServerDomainBlockedByNetworkRule проверяет, что запрет по сети
// действует и на запрос с именем узла.
//
// Имя разрешается в адрес локального сервера, поэтому запрос «localhost»
// раньше проходил, хотя прямой запрос к 127.0.0.1 отклонялся.
func TestServerDomainBlockedByNetworkRule(t *testing.T) {
	network, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}

	code := connectRequestDomain(t, proxyAddr, "localhost", 80)
	if code != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", code, socks.RepNotAllowed)
	}
}

// TestServerDomainMixedAnswers проверяет, что запрещённый адрес в ответе
// DNS не мешает подключению по разрешённому адресу.
//
// Перебор адресов не должен обходить правила: каждый адрес проверяется
// отдельно, и сервер подключается к тому, который разрешён.
func TestServerDomainMixedAnswers(t *testing.T) {
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	network, err := config.ParseAddress("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("127.0.0.1"),
	}}

	code := connectRequestDomain(t, proxyAddr, "mixed.example", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
}

// TestServerDomainAllAddressesBlocked проверяет, что запрос отклоняется, если
// запрещены все адреса ответа DNS.
func TestServerDomainAllAddressesBlocked(t *testing.T) {
	network, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"),
	}}

	code := connectRequestDomain(t, proxyAddr, "blocked.example", 80)
	if code != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", code, socks.RepNotAllowed)
	}
}

// TestServerDomainRuleOrder проверяет, что доменное правило сохраняет
// приоритет над более поздним запретом по адресу.
//
// Порядок правил задаёт исход: первое совпавшее правило определяет
// результат, поэтому более раннее разрешающее доменное правило
// намеренно имеет приоритет.
func TestServerDomainRuleOrder(t *testing.T) {
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	network, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	host, err := config.ParseAddress("allowed.example")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: host,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}

	code := connectRequestDomain(t, proxyAddr, "allowed.example", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
}

// TestServerDomainResolvedOnce проверяет, что имя узла разрешается один раз.
//
// Повторное разрешение позволяло бы подменить ответ DNS между проверкой
// правил и установлением соединения.
func TestServerDomainResolvedOnce(t *testing.T) {
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	srv, proxyAddr := testServer(t, defaultConfig())
	resolver := &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	srv.resolver = resolver

	code := connectRequestDomain(t, proxyAddr, "once.example", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
	if resolver.calls != 1 {
		t.Errorf("the name was resolved %d times, want 1", resolver.calls)
	}
}

// TestServerDomainResolveError проверяет, что ошибка разрешения имени
// приводит к отказу, а не к соединению с непроверенным адресом.
func TestServerDomainResolveError(t *testing.T) {
	srv, proxyAddr := testServer(t, defaultConfig())
	srv.resolver = &staticResolver{err: errors.New("no such host")}

	code := connectRequestDomain(t, proxyAddr, "missing.example", 80)
	if code != byte(socks.RepHostUnreachable) {
		t.Errorf("reply code = %d, want %d", code, socks.RepHostUnreachable)
	}
}

// TestServerConnectV4aDomainBlockedByNetworkRule проверяет, что запрет по
// сети действует и на запрос SOCKS4a с именем узла.
//
// Поведение должно совпадать с SOCKS5: имя разрешается в адрес, и правила
// проверяют именно его.
func TestServerConnectV4aDomainBlockedByNetworkRule(t *testing.T) {
	network, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: network,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Запрос CONNECT протокола SOCKS4a с именем узла.
	request := []byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1, 0x00}
	request = append(request, []byte("localhost")...)
	request = append(request, 0x00)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 91 {
		t.Errorf("reply code = %d, want 91", reply[1])
	}
}

// connectRequestDomain отправляет запрос CONNECT с именем узла и возвращает
// код ответа.
func connectRequestDomain(t *testing.T, proxyAddr, host string, port uint16) byte {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	request = append(request, []byte(host)...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	return head[1]
}

func TestServerBlockedByRule(t *testing.T) {
	cfg := defaultConfig()
	// Блокируем все запросы к адресам локальной сети.
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	io.ReadFull(reader, make([]byte, 2))

	request := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50}
	conn.Write(request)

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", head[1], socks.RepNotAllowed)
	}
}

func TestServerBlockedByClientRule(t *testing.T) {
	cfg := defaultConfig()
	cfg.ClientRules = []*config.Rule{
		{Type: config.ClientRule, Action: config.Block,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Соединение закрывается без ответа.
	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := reader.Peek(1); err == nil {
		t.Error("expected the connection to be closed")
	}
}

// writeHtpasswd записывает файл htpasswd с заданными пользователями и
// паролями.
//
// Пароли сохраняются в виде bcrypt: проверка пароля должна работать так же,
// как с файлами, созданными настоящей утилитой htpasswd.
func writeHtpasswd(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	var content strings.Builder
	for user, password := range entries {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), 5)
		if err != nil {
			t.Fatalf("GenerateFromPassword: %v", err)
		}
		content.WriteString(user + ":" + string(hash) + "\n")
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// connectRequestWithAuth отправляет запрос CONNECT с учётными данными и
// возвращает код ответа.
func connectRequestWithAuth(t *testing.T, proxyAddr, user, password string, port uint16) byte {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, []byte(user)...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, []byte(password)...)
	if _, err := conn.Write(auth); err != nil {
		t.Fatalf("Write credentials: %v", err)
	}

	status := make([]byte, 2)
	if _, err := io.ReadFull(reader, status); err != nil {
		t.Fatalf("Read status: %v", err)
	}
	if status[1] != 0x00 {
		t.Fatalf("authentication status = %d, want 0", status[1])
	}

	request := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	return head[1]
}

// echoServerPort возвращает адрес echo-сервера и его порт.
func echoServerPort(t *testing.T) (string, uint16) {
	t.Helper()
	target := echoServer(t)
	_, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}
	return target, port
}

// TestServerRulePasswordFileOverridesGlobal проверяет, что глобальный пароль
// не принимается для правила с собственными файлами.
//
// Раньше аутентификация всегда шла по общим файлам, поэтому ограничение
// правила не действовало: пользователь с глобальным паролем получал доступ
// по правилу, требующему другой файл.
func TestServerRulePasswordFileOverridesGlobal(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global")
	rulePath := filepath.Join(dir, "rule")
	writeHtpasswd(t, globalPath, map[string]string{"alice": "global-secret"})
	writeHtpasswd(t, rulePath, map[string]string{"alice": "rule-secret"})

	_, port := echoServerPort(t)

	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.PasswordFiles = []string{globalPath}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			Commands:      []config.Command{config.CmdConnect},
			PasswordFiles: []string{rulePath}},
	}
	_, proxyAddr := testServer(t, cfg)

	// Глобальный пароль проходит первичную проверку, но не подтверждается
	// файлом правила: запрос должен быть отклонён.
	code := connectRequestWithAuth(t, proxyAddr, "alice", "global-secret", port)
	if code != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", code, socks.RepNotAllowed)
	}

	// Пароль файла правила подходит.
	code = connectRequestWithAuth(t, proxyAddr, "alice", "rule-secret", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
}

// TestServerRulePasswordFileOnly проверяет, что конфигурация только с
// файлами правил работает: общие файлы не обязательны.
func TestServerRulePasswordFileOnly(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "rule")
	writeHtpasswd(t, rulePath, map[string]string{"bob": "bob-secret"})

	_, port := echoServerPort(t)

	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			Commands:      []config.Command{config.CmdConnect},
			PasswordFiles: []string{rulePath}},
	}
	_, proxyAddr := testServer(t, cfg)

	code := connectRequestWithAuth(t, proxyAddr, "bob", "bob-secret", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
}

// TestServerRulePasswordFileGlobalFallback проверяет, что правило без
// собственных файлов использует общие файлы.
func TestServerRulePasswordFileGlobalFallback(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global")
	writeHtpasswd(t, globalPath, map[string]string{"carol": "global-secret"})
	privatePath := filepath.Join(dir, "private")
	writeHtpasswd(t, privatePath, map[string]string{"carol": "private-secret"})

	_, port := echoServerPort(t)

	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.PasswordFiles = []string{globalPath}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	private := *cfg.SocksRules[0]
	private.Commands = []config.Command{config.CmdBind}
	private.PasswordFiles = []string{privatePath}
	cfg.SocksRules = append([]*config.Rule{&private}, cfg.SocksRules...)
	_, proxyAddr := testServer(t, cfg)

	code := connectRequestWithAuth(t, proxyAddr, "carol", "global-secret", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
	// Первичное согласование успешно, но правило CONNECT использует
	// только общий файл; пароль от BIND не должен подойти.
	if code := connectRequestWithAuth(t, proxyAddr, "carol", "private-secret", port); code != byte(socks.RepNotAllowed) {
		t.Errorf("private password for global rule: code = %d", code)
	}
}

func TestAnonymousRequestWithRulePasswordFile(t *testing.T) {
	cfg := defaultConfig()
	path := filepath.Join(t.TempDir(), "private")
	writeHtpasswd(t, path, map[string]string{"alice": "secret"})
	protected := *cfg.SocksRules[0]
	protected.PasswordFiles = []string{path}
	protected.Throttle, protected.ThrottleInterval = 1, 60
	protected.Commands = []config.Command{config.CmdConnect, config.CmdBind, config.CmdUDPAssociate}
	cfg.SocksRules = append([]*config.Rule{&protected}, cfg.SocksRules...)
	srv, addr := testServer(t, cfg)
	if code := connectRequest(t, addr, echoServer(t)); code != byte(socks.RepNotAllowed) {
		t.Errorf("anonymous CONNECT: code = %d", code)
	}
	for _, cmd := range []socks.Command{socks.CmdBind, socks.CmdUDPAssociate} {
		conn := sendAnonymousRequest(t, addr, cmd, netip.AddrPort{})
		var head [4]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			t.Fatal(err)
		}
		if head[1] != byte(socks.RepNotAllowed) {
			t.Errorf("anonymous %s: code = %d", cmd, head[1])
		}
	}
	state := srv.state.Load()
	if !state.rules.acquire(&protected) {
		t.Fatal("an unauthenticated request consumed the protected rule's throttle")
	}
	state.rules.release(&protected)
	for _, cmd := range []config.Command{config.CmdConnect, config.CmdBind} {
		info := requestInfo{Src: netip.MustParseAddr("127.0.0.1"), Method: "none", Command: cmd, ProxyProtocol: config.SocksV4, Protocol: config.ProtoTCP}
		d := state.rules.matchSocksAddress(info, info.Src)
		if d.Allowed || d.Rule != &protected {
			t.Errorf("anonymous SOCKS4 %s: wrong policy decision %+v", cmd, d)
		}
	}
}

// TestServerRulePasswordFileMissing проверяет, что конфигурация с
// отсутствующим файлом правила отклоняется при запуске.
//
// Частично применённые учётные данные не публикуются: сервер не должен
// принимать запросы по наполовину загруженной конфигурации.
func TestServerRulePasswordFileMissing(t *testing.T) {
	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			Commands:      []config.Command{config.CmdConnect},
			PasswordFiles: []string{filepath.Join(t.TempDir(), "missing")}},
	}
	if _, err := New(Options{Config: cfg, Logger: logging.NewDiscard()}); err == nil {
		t.Fatal("expected an error for a missing credential file")
	}
}

// TestServerConnectV5PayloadWithRequest проверяет, что данные, присланные
// вместе с запросом, не теряются.
//
// Буфер чтения протокола может содержать полезную нагрузку сразу после
// запроса. Раньше эти байты терялись: чтение продолжалось уже из сокета, а
// буфер оставался непрочитанным.
func TestServerConnectV5PayloadWithRequest(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	host, portText, _ := net.SplitHostPort(target)
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	// Запрос и полезная нагрузка отправляются одной записью.
	payload := []byte("payload-with-request")
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, net.ParseIP(host).To4()...)
	request = append(request, byte(port>>8), byte(port))
	request = append(request, payload...)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want %d", head[1], socks.RepSuccess)
	}
	// Адрес в ответе.
	if _, err := io.ReadFull(reader, make([]byte, 6)); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}

	// Нагрузка должна быть доставлена назначению.
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read payload: %v", err)
	}
	if string(buf) != string(payload) {
		t.Errorf("read %q, want %q", buf, payload)
	}
}

// TestServerConnectV4PayloadWithRequest проверяет, что данные, присланные
// вместе с запросом SOCKS4, не теряются.
func TestServerConnectV4PayloadWithRequest(t *testing.T) {
	target := echoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	host, portText, _ := net.SplitHostPort(target)
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	payload := []byte("socks4-payload")
	request := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	request = append(request, net.ParseIP(host).To4()...)
	request = append(request, 0x00)
	request = append(request, payload...)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 90 {
		t.Fatalf("reply code = %d, want 90", reply[1])
	}

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read payload: %v", err)
	}
	if string(buf) != string(payload) {
		t.Errorf("read %q, want %q", buf, payload)
	}
}

// TestServerConnectPayloadSizes проверяет, что нагрузка передаётся при любом
// размере, в том числе больше размера буфера протокола.
func TestServerConnectPayloadSizes(t *testing.T) {
	sizes := []int{0, 1, 100, 4096, 8192, 20000}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			target := echoServer(t)
			_, proxyAddr := testServer(t, defaultConfig())

			conn, err := net.Dial("tcp", proxyAddr)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))

			reader := bufio.NewReader(conn)
			if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
				t.Fatalf("Write greeting: %v", err)
			}
			if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
				t.Fatalf("Read method selection: %v", err)
			}

			host, portText, _ := net.SplitHostPort(target)
			var port uint16
			if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
				t.Fatalf("Sscanf: %v", err)
			}

			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i % 251)
			}

			request := []byte{0x05, 0x01, 0x00, 0x01}
			request = append(request, net.ParseIP(host).To4()...)
			request = append(request, byte(port>>8), byte(port))
			request = append(request, payload...)
			if _, err := conn.Write(request); err != nil {
				t.Fatalf("Write request: %v", err)
			}

			head := make([]byte, 4)
			if _, err := io.ReadFull(reader, head); err != nil {
				t.Fatalf("Read reply: %v", err)
			}
			if head[1] != byte(socks.RepSuccess) {
				t.Fatalf("reply code = %d, want %d", head[1], socks.RepSuccess)
			}
			if _, err := io.ReadFull(reader, make([]byte, 6)); err != nil {
				t.Fatalf("Read bound address: %v", err)
			}

			if size == 0 {
				return
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(reader, buf); err != nil {
				t.Fatalf("Read payload: %v", err)
			}
			if !bytes.Equal(buf, payload) {
				t.Error("the payload was corrupted")
			}
		})
	}
}

// sendBindRequest отправляет запрос BIND и возвращает соединение.
//
// В отличие от bindRequest, функция не ожидает ответа об успехе: запрос
// может быть отклонён по пределу числа сессий.
func sendBindRequest(t *testing.T, proxyAddr string, expected netip.AddrPort) net.Conn {
	t.Helper()
	return sendAnonymousRequest(t, proxyAddr, socks.CmdBind, expected)
}

func sendAnonymousRequest(t *testing.T, proxyAddr string, cmd socks.Command, expected netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	addr := expected.Addr()
	if !addr.Is4() {
		addr = netip.MustParseAddr("0.0.0.0")
	}
	v4 := addr.As4()
	request := []byte{0x05, byte(cmd), 0x00, 0x01}
	request = append(request, v4[:]...)
	request = append(request, byte(expected.Port()>>8), byte(expected.Port()))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	return conn
}

// sendBindDomainRequest отправляет запрос BIND с именем узла и возвращает
// соединение вместе с номером порта прослушивания.
//
// В отличие от bindRequest, функция не ожидает ответа об успехе: запрос
// может быть отклонён.
func sendBindDomainRequest(t *testing.T, proxyAddr, host string, port uint16) (net.Conn, *bufio.Reader, uint16) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	request := []byte{0x05, 0x02, 0x00, 0x03, byte(len(host))}
	request = append(request, []byte(host)...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want %d", head[1], socks.RepSuccess)
	}
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	return conn, reader, binary.BigEndian.Uint16(bound[4:6])
}

// TestServerBindDomainAcceptsResolvedAddress проверяет, что участником BIND
// с доменным назначением принимается подключение с разрешённого адреса.
//
// Ожидаемые адреса берутся из разрешения имени, поэтому участник с другого
// адреса отклоняется.
func TestServerBindDomainAcceptsResolvedAddress(t *testing.T) {
	srv, proxyAddr := testServer(t, defaultConfig())
	srv.resolver = &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"),
	}}

	client, reader, listenPort := sendBindDomainRequest(t, proxyAddr, "peer.example", 0)

	go func() {
		time.Sleep(200 * time.Millisecond)
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(200 * time.Millisecond)
		c.Write([]byte("from peer"))
		time.Sleep(time.Second)
	}()

	// Второй ответ сообщает, что участник принят.
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read second reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("second reply code = %d, want %d", head[1], socks.RepSuccess)
	}
	if _, err := io.ReadFull(reader, make([]byte, 6)); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	_ = client
}

// TestServerBindDomainRejectsForeignAddress проверяет, что участник с
// адреса, не входящего в разрешённые, отклоняется.
//
// Раньше ожидаемый адрес для доменного запроса был невалиден, поэтому
// принималось любое подключение.
func TestServerBindDomainRejectsForeignAddress(t *testing.T) {
	cfg := defaultConfig()
	// Короткое ожидание подключения участника: тест проверяет отказ по
	// проверке источника, а не успешное установление сессии.
	cfg.Timeout.Connect = 2
	srv, proxyAddr := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}

	client, reader, listenPort := sendBindDomainRequest(t, proxyAddr, "peer.example", 0)

	go func() {
		time.Sleep(200 * time.Millisecond)
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
		if err != nil {
			return
		}
		time.Sleep(2 * time.Second)
		c.Close()
	}()

	// Второго ответа об успехе не должно быть: клиент увидит закрытие
	// соединения по истечении таймаута ожидания.
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err == nil && head[1] == byte(socks.RepSuccess) {
		t.Error("a foreign participant should not have been accepted")
	}
	_ = client
}

// TestServerBindDomainChecksPort проверяет, что порт участника проверяется
// независимо от адреса.
//
// Неуказанный адрес не должен отменять проверку порта: иначе участник с
// чужим портом принимался бы как допустимый.
func TestServerBindDomainChecksPort(t *testing.T) {
	cfg := defaultConfig()
	// Короткое ожидание подключения участника: тест проверяет проверку
	// порта, а не успешное установление сессии.
	cfg.Timeout.Connect = 2
	srv, proxyAddr := testServer(t, cfg)
	// Разрешение даёт неопределённый адрес: клиент источник не указал.
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("0.0.0.0")}}

	// Порт участника задан и не совпадает с портом подключения.
	_, reader, listenPort := sendBindDomainRequest(t, proxyAddr, "peer.example", 1)

	go func() {
		time.Sleep(200 * time.Millisecond)
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
		if err != nil {
			return
		}
		time.Sleep(2 * time.Second)
		c.Close()
	}()

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err == nil && head[1] == byte(socks.RepSuccess) {
		t.Error("a participant with a wrong port should not have been accepted")
	}
}

// TestServerBindDomainResolveError проверяет, что ошибка разрешения имени не
// превращается в разрешение любого участника.
//
// Ошибка DNS должна приводить к отказу, а не к ожиданию подключения от
// кого угодно.
func TestServerBindDomainResolveError(t *testing.T) {
	srv, proxyAddr := testServer(t, defaultConfig())
	srv.resolver = &staticResolver{err: errors.New("no such host")}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	request := []byte{0x05, 0x02, 0x00, 0x03, 11}
	request = append(request, []byte("peer.example")...)
	request = append(request, 0x00, 0x50)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] == byte(socks.RepSuccess) {
		t.Error("the request should have been rejected after the resolve error")
	}
}

// TestServerSessionCountPerCommand проверяет, что каждая сессия занимает
// ровно одно место в общем счётчике сессий.
//
// Раньше команда UDP ASSOCIATE резервировала место дважды, из-за чего
// предел числа сессий срабатывал вдвое раньше, а счётчик не сходился с
// числом активных сессий.
func TestServerSessionCountPerCommand(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	srv, proxyAddr := testServer(t, cfg)

	// Первая сессия CONNECT занимает одно место.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, net.ParseIP(host).To4()...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want %d", head[1], socks.RepSuccess)
	}

	// Ассоциация UDP занимает ровно одно место.
	udpClient, _, _ := openUDPAssociation(t, proxyAddr)
	defer udpClient.Close()
	time.Sleep(100 * time.Millisecond)

	if got := srv.activeSessions.Load(); got != 2 {
		t.Errorf("active sessions = %d, want 2", got)
	}
}

// TestServerSessionLimitCountsUDPAssociate проверяет, что предел числа
// сессий учитывает ассоциацию UDP один раз.
//
// При двойном резервировании вторая ассоциация отклонялась уже при
// пределе в одну сессию.
func TestServerSessionLimitCountsUDPAssociate(t *testing.T) {
	cfg := defaultConfig()
	cfg.MaxSessions = 1
	_, proxyAddr := testServer(t, cfg)

	// Первая ассоциация занимает единственное место.
	first, _, _ := openUDPAssociation(t, proxyAddr)
	defer first.Close()
	time.Sleep(100 * time.Millisecond)

	// Вторая ассоциация должна быть отклонена.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	request := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] == byte(socks.RepSuccess) {
		t.Error("the second association should have been rejected")
	}
}

// TestServerRuleSessionLimitAppliesToBind проверяет, что предел сессий
// правила действует для команды BIND.
//
// Раньше место в правиле резервировалось только для CONNECT, поэтому
// ограничение правила обходилось командой BIND.
func TestServerRuleSessionLimitAppliesToBind(t *testing.T) {
	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			MaxSessions: 1},
	}
	// Короткое ожидание подключения участника: тест проверяет отказ по
	// пределу, а не успешное установление сессии.
	cfg.Timeout.Connect = 2
	_, proxyAddr := testServer(t, cfg)

	// Первый запрос BIND занимает единственное место в правиле.
	first := sendBindRequest(t, proxyAddr, netip.AddrPort{})
	defer first.Close()
	time.Sleep(200 * time.Millisecond)

	// Второй запрос BIND должен быть отклонён.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	request := []byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] == byte(socks.RepSuccess) {
		t.Error("the second bind request should have been rejected")
	}
}

// TestServerRulePasswordFileEmptyPassword проверяет, что пустой пароль
// проверяется по файлу правила.
//
// RFC 1929 допускает пустой пароль, поэтому решение о доступе не может
// опираться на сам пароль: пустое значение — такой же пароль, как и любой
// другой.
func TestServerRulePasswordFileEmptyPassword(t *testing.T) {
	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global")
	rulePath := filepath.Join(dir, "rule")
	writeHtpasswd(t, globalPath, map[string]string{"dave": "global-secret"})
	writeHtpasswd(t, rulePath, map[string]string{"dave": ""})

	_, port := echoServerPort(t)

	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.PasswordFiles = []string{globalPath}
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			Commands:      []config.Command{config.CmdConnect},
			PasswordFiles: []string{rulePath}},
	}
	_, proxyAddr := testServer(t, cfg)

	// Пустой пароль принадлежит файлу правила: запрос разрешается.
	code := connectRequestWithAuth(t, proxyAddr, "dave", "", port)
	if code != byte(socks.RepSuccess) {
		t.Errorf("reply code = %d, want %d", code, socks.RepSuccess)
	}
}

func TestServerUsernameAuthentication(t *testing.T) {
	dir := t.TempDir()
	htpasswdPath := filepath.Join(dir, "htpasswd")
	// Хэш bcrypt пароля «secret».
	content := "alice:$2y$05$lMXbrIfG1dSbeXwHqFS6S.OrS7M.J79BULT2e3S3NP8inTvDLVKSq\n"
	if err := os.WriteFile(htpasswdPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := defaultConfig()
	cfg.SocksAuth = []string{"username"}
	cfg.PasswordFiles = []string{htpasswdPath}

	_, proxyAddr := testServer(t, cfg)

	// Учётные данные должны быть приняты.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	reader := bufio.NewReader(conn)
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	reply := make([]byte, 2)
	io.ReadFull(reader, reply)
	if reply[1] != 0x02 {
		t.Fatalf("method selection = % x, want 05 02", reply)
	}

	auth := []byte{0x01, 0x05}
	auth = append(auth, []byte("alice")...)
	auth = append(auth, 0x06)
	auth = append(auth, []byte("secret")...)
	conn.Write(auth)

	status := make([]byte, 2)
	if _, err := io.ReadFull(reader, status); err != nil {
		t.Fatalf("Read status: %v", err)
	}
	if status[1] != 0x00 {
		t.Fatalf("authentication status = %d, want 0", status[1])
	}
	conn.Close()

	// Неверный пароль должен быть отклонён.
	conn2, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn2.Close()
	reader2 := bufio.NewReader(conn2)
	conn2.SetDeadline(time.Now().Add(10 * time.Second))

	conn2.Write([]byte{0x05, 0x02, 0x00, 0x02})
	if _, err := io.ReadFull(reader2, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	auth = []byte{0x01, 0x05}
	auth = append(auth, []byte("alice")...)
	auth = append(auth, 0x06)
	auth = append(auth, []byte("wrong!")...)
	conn2.Write(auth)

	status = make([]byte, 2)
	if _, err := io.ReadFull(reader2, status); err != nil {
		t.Fatalf("Read status: %v", err)
	}
	if status[1] != 0x01 {
		t.Errorf("authentication status = %d, want 1", status[1])
	}
}

func TestServerUDPMultiplex(t *testing.T) {
	// UDP-сервер, возвращающий эхо.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP(buf[:n], from)
		}
	}()

	_, proxyAddr := testServer(t, defaultConfig())

	client, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(client)
	client.Write([]byte{0x05, 0x01, 0x00})
	io.ReadFull(reader, make([]byte, 2))

	// Запрос UDP ASSOCIATE.
	request := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	client.Write(request)

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	if head[3] != 0x01 {
		t.Fatalf("address type = %d, want 1", head[3])
	}
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	udpPort := binary.BigEndian.Uint16(bound[4:6])

	// Отправляем пакет через ассоциацию.
	udpConn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(10 * time.Second))

	dst := conn.LocalAddr().(*net.UDPAddr)
	dstPort := uint16(dst.Port)
	payload := []byte("udp payload")
	header := []byte{0, 0, 0, 1}
	header = append(header, dst.IP.To4()...)
	header = append(header, byte(dstPort>>8), byte(dstPort))
	header = append(header, payload...)

	if _, err := udpConn.Write(header); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	buf := make([]byte, 2048)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	// Ответ содержит заголовок UDP протокола SOCKS5.
	if n < 10 {
		t.Fatalf("reply is too short: %d bytes", n)
	}
	// Полезная нагрузка должна в точности совпадать с нагрузкой запроса;
	// заголовок запроса пересылаться не должен.
	if got := string(buf[10:n]); got != "udp payload" {
		t.Errorf("payload = %q, want %q", got, "udp payload")
	}
}

func TestServerReload(t *testing.T) {
	srv, _ := testServer(t, defaultConfig())

	newCfg := defaultConfig()
	newCfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	if err := srv.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if srv.Config() != newCfg {
		t.Error("the configuration was not replaced")
	}
	previous := srv.state.Load()
	changed := defaultConfig()
	changed.Listen[0].Port = 1081
	if err := srv.Reload(changed); err == nil || !strings.Contains(err.Error(), "restart") || srv.state.Load() != previous {
		t.Fatalf("changed listener did not reject the entire reload: %v", err)
	}
	invalid := defaultConfig()
	path := filepath.Join(t.TempDir(), "bad.htpasswd")
	if err := os.WriteFile(path, []byte("carol:{SHA}AA==\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid.PasswordFiles = []string{path}
	if err := srv.Reload(invalid); err == nil || srv.state.Load() != previous {
		t.Fatal("malformed password hash replaced the active snapshot")
	}
	bad := defaultConfig()
	bad.SocksRules[0].Commands = []config.Command{config.CmdConnect}
	bad.SocksRules[0].PasswordFiles = []string{t.TempDir() + "/missing"}
	if err := srv.Reload(bad); err == nil || srv.state.Load() != previous {
		t.Fatal("failed credential reload must retain the previous snapshot")
	}
}

func TestServerBind(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	client, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(client)
	client.Write([]byte{0x05, 0x01, 0x00})
	io.ReadFull(reader, make([]byte, 2))

	// Клиент указывает сторону, которая подключится к серверу: адрес и порт
	// источника. Порт выбирается заранее, чтобы подключиться с него.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	request := []byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1}
	request = append(request, byte(port>>8), byte(port))
	client.Write(request)

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	// Ответ содержит тип адреса, адрес и порт прослушивания.
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	listenPort := binary.BigEndian.Uint16(bound[4:6])
	if listenPort == 0 {
		t.Error("the server returned an empty bound port")
	}

	// Удалённая сторона подключается к прослушивающему сокету сервера с
	// порта, указанного в запросе.
	go func() {
		time.Sleep(100 * time.Millisecond)
		c, err := net.DialTCP("tcp",
			&net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: port},
			&net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(listenPort)})
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(100 * time.Millisecond)
		c.Write([]byte("from peer"))
		time.Sleep(time.Second)
	}()

	// Второй ответ сообщает клиенту, где находится противоположная
	// сторона.
	head2 := make([]byte, 4)
	if _, err := io.ReadFull(reader, head2); err != nil {
		t.Fatalf("Read second reply: %v", err)
	}
	if head2[1] != 0x00 {
		t.Fatalf("second reply code = %d, want 0", head2[1])
	}
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read peer address: %v", err)
	}
	if !net.IP(bound[:4]).Equal(net.IPv4(127, 0, 0, 1)) || int(binary.BigEndian.Uint16(bound[4:])) != port {
		t.Errorf("second reply endpoint = %v:%d, want 127.0.0.1:%d", net.IP(bound[:4]), binary.BigEndian.Uint16(bound[4:]), port)
	}

	// Данные противоположной стороны должны дойти до клиента.
	buf := make([]byte, 9)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf) != "from peer" {
		t.Errorf("read %q, want %q", buf, "from peer")
	}
}

// geoTestDatabase собирает базу GeoIP с заданными сетями.
//
// Файл базы записывается во временный каталог, а конфигурация ссылается на
// него параметром geoip_file.
func geoTestDatabase(t *testing.T, dir string, code string, nets ...string) string {
	t.Helper()
	varint := func(v uint64) []byte {
		var out []byte
		for v >= 0x80 {
			out = append(out, byte(v)|0x80)
			v >>= 7
		}
		return append(out, byte(v))
	}
	field := func(num int, value []byte) []byte {
		out := varint(uint64(num)<<3 | 2)
		out = append(out, varint(uint64(len(value)))...)
		return append(out, value...)
	}

	entry := field(1, []byte(code))
	for _, net := range nets {
		addr, bits, _ := strings.Cut(net, "/")
		var prefixLen int
		for _, c := range bits {
			prefixLen = prefixLen*10 + int(c-'0')
		}
		raw := netip.MustParseAddr(addr).AsSlice()

		cidr := field(1, raw)
		cidr = append(cidr, 0x10)
		cidr = append(cidr, varint(uint64(prefixLen))...)

		entry = append(entry, field(2, cidr)...)
	}
	data := field(1, entry)

	path := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

// TestServerClientRuleByCountry проверяет фильтрацию клиентов по стране.
func TestServerClientRuleByCountry(t *testing.T) {
	dir := t.TempDir()
	geoPath := geoTestDatabase(t, dir, "TEST", "127.0.0.0/8")

	cfg := defaultConfig()
	cfg.GeoIPFile = geoPath
	cfg.Geo = nil
	geo, err := config.LoadGeoIP(geoPath)
	if err != nil {
		t.Fatalf("LoadGeoIP: %v", err)
	}
	cfg.Geo = geo
	cfg.ClientRules = []*config.Rule{
		{Type: config.ClientRule, Action: config.Pass,
			From: config.Address{Kind: config.KindGeo, GeoCodes: []string{"TEST"}},
			To:   config.AnyAddress(), FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Клиент из сети TEST должен быть принят: соединение не закрывается.
	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := reader.Peek(2); err != nil {
		t.Errorf("клиент из страны TEST отклонён: %v", err)
	}
}

// TestServerClientRuleByCountryBlocked проверяет блокировку клиента, чья
// страна не подходит ни под одно правило.
func TestServerClientRuleByCountryBlocked(t *testing.T) {
	dir := t.TempDir()
	geoPath := geoTestDatabase(t, dir, "OTHER", "127.0.0.0/8")

	cfg := defaultConfig()
	cfg.GeoIPFile = geoPath
	geo, err := config.LoadGeoIP(geoPath)
	if err != nil {
		t.Fatalf("LoadGeoIP: %v", err)
	}
	cfg.Geo = geo
	cfg.ClientRules = []*config.Rule{
		{Type: config.ClientRule, Action: config.Block,
			From: config.Address{Kind: config.KindGeo, GeoCodes: []string{"TEST"}},
			To:   config.AnyAddress(), FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Соединение закрывается без ответа.
	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := reader.Peek(1); err == nil {
		t.Error("expected the connection to be closed")
	}
}

// TestServerClientBlockLoggedAsWarning проверяет, что отказ клиенту по
// клиентским правилам записывается в журнал с уровнем warning.
//
// Уровень info не должен скрывать такие отказы: они показывают, каким
// клиентам закрыт доступ.
func TestServerClientBlockLoggedAsWarning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	logger, err := logging.New(logging.Options{
		Level:      logging.LevelInfo,
		File:       path,
		FileFormat: logging.FormatJSON,
	})
	if err != nil {
		t.Fatalf("New logger: %v", err)
	}
	defer logger.Close()

	cfg := defaultConfig()
	cfg.ClientRules = []*config.Rule{
		{Type: config.ClientRule, Action: config.Block,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServerWithLogger(t, cfg, logger)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Соединение закрывается без ответа.
	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := reader.Peek(1); err == nil {
		t.Error("expected the connection to be closed")
	}

	// Запись об отказе появляется в журнале с уровнем warning.
	lines := readLogLines(t, path)
	found := false
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the record is not valid JSON: %v (%q)", err, line)
		}
		if record["msg"] != "client blocked" {
			continue
		}
		found = true
		if record["level"] != "WARN" {
			t.Errorf("level = %v, want WARN", record["level"])
		}
		client, _ := record["client"].(string)
		if client == "" {
			t.Errorf("the record has no client address: %q", line)
		}
	}
	if !found {
		t.Errorf("the journal has no record about the blocked client: %v", lines)
	}
}

// readLogLines возвращает строки файла журнала.
func readLogLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// TestServerCloseWithActiveSession проверяет, что остановка сервера не ждёт
// естественного окончания установленных сессий.
//
// Сессия, через которую идёт трафик, может длиться бесконечно. Остановка
// сервера должна закрывать её, иначе ожидание завершения сессий никогда не
// заканчивается и процесс приходится убивать.
func TestServerCloseWithActiveSession(t *testing.T) {
	target := echoServer(t)
	srv, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Запрос CONNECT к эхо-серверу.
	host, port, _ := net.SplitHostPort(target)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3]}
	request = append(request, byte(atoiPort(port)>>8), byte(atoiPort(port)))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	// Ответ содержит код, тип адреса, адрес и порт.
	head := make([]byte, 10)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	// Сессия установлена и активна.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("Write payload: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatalf("Read echo: %v", err)
	}

	// Остановка завершается быстро, несмотря на активную сессию.
	done := make(chan error, 1)
	go func() {
		done <- srv.Close()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not finish: the server waits for the active session")
	}

	// Соединение клиента закрыто.
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := reader.Read(make([]byte, 1)); err == nil {
		t.Error("expected the client connection to be closed")
	}
}

// atoiPort возвращает номер порта из строки.
func atoiPort(text string) int {
	port, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}
	return port
}

// udpEchoServer запускает UDP-сервер, возвращающий эхо, и возвращает его
// адрес.
func udpEchoServer(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			conn.WriteToUDP(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// openUDPAssociation устанавливает ассоциацию UDP и возвращает адрес сокета,
// в который клиент отправляет пакеты.
func openUDPAssociation(t *testing.T, proxyAddr string) (net.Conn, *bufio.Reader, uint16) {
	t.Helper()
	client, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(client)
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Запрос UDP ASSOCIATE.
	if _, err := client.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	return client, reader, binary.BigEndian.Uint16(bound[4:6])
}

// sendUDPPacket отправляет пакет через ассоциацию к заданному назначению.
func sendUDPPacket(t *testing.T, udpPort uint16, dst *net.UDPAddr, payload string) net.Conn {
	t.Helper()
	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	header := []byte{0, 0, 0, 1}
	header = append(header, dst.IP.To4()...)
	header = append(header, byte(dst.Port>>8), byte(dst.Port))
	header = append(header, payload...)
	if _, err := conn.Write(header); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}
	return conn
}

// TestServerUDPRuleBlocksDestination проверяет, что правила socks
// применяются к назначениям пакетов внутри ассоциации.
//
// Правило, запрещающее доступ к локальной сети, должно действовать и на
// трафик UDP: иначе ограничение обходится через ассоциацию.
func TestServerUDPRuleBlocksDestination(t *testing.T) {
	echo := udpEchoServer(t)

	local, err := config.ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		// Трафик к локальной сети запрещён.
		{Type: config.SocksRule, Action: config.Block,
			From: config.AnyAddress(), To: local,
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
		// Остальное разрешено.
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort()},
	}
	_, proxyAddr := testServer(t, cfg)

	_, _, udpPort := openUDPAssociation(t, proxyAddr)
	conn := sendUDPPacket(t, udpPort, echo, "blocked payload")

	// Ответа нет: пакет отброшен по правилам.
	buf := make([]byte, 2048)
	if _, err := conn.Read(buf); err == nil {
		t.Error("expected no reply: the packet must be blocked by the ruleset")
	}
}

// TestServerUDPRuleAllowsDestination проверяет, что разрешающее правило не
// ломает передачу данных.
func TestServerUDPRuleAllowsDestination(t *testing.T) {
	echo := udpEchoServer(t)

	cfg := defaultConfig()
	_, proxyAddr := testServer(t, cfg)

	_, _, udpPort := openUDPAssociation(t, proxyAddr)
	conn := sendUDPPacket(t, udpPort, echo, "allowed payload")

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	if n < 10 {
		t.Fatalf("reply is too short: %d bytes", n)
	}
	if got := string(buf[10:n]); got != "allowed payload" {
		t.Errorf("payload = %q, want %q", got, "allowed payload")
	}
}

// openUDPAssociationWithTarget устанавливает ассоциацию UDP, указывая
// ожидаемый источник пакетов.
func openUDPAssociationWithTarget(t *testing.T, proxyAddr string, expected netip.AddrPort) (net.Conn, *bufio.Reader, uint16) {
	t.Helper()
	client, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(client)
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Запрос UDP ASSOCIATE с указанным источником пакетов. Адрес всегда
	// задаётся как IPv4, в том числе нулевой.
	request := []byte{0x05, 0x03, 0x00, 0x01}
	addr := expected.Addr()
	if !addr.Is4() {
		addr = netip.MustParseAddr("0.0.0.0")
	}
	v4 := addr.As4()
	request = append(request, v4[:]...)
	request = append(request, byte(expected.Port()>>8), byte(expected.Port()))
	if _, err := client.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	return client, reader, binary.BigEndian.Uint16(bound[4:6])
}

// TestServerUDPAssociateExpectedSource проверяет, что пакеты принимаются с
// адреса и порта, указанных в запросе UDP ASSOCIATE.
func TestServerUDPAssociateExpectedSource(t *testing.T) {
	for _, portKnown := range []bool{true, false} {
		t.Run(fmt.Sprintf("portKnown=%v", portKnown), func(t *testing.T) {
			testUDPAssociateExpectedSource(t, portKnown)
		})
	}
}

func testUDPAssociateExpectedSource(t *testing.T, portKnown bool) {
	t.Helper()
	echo := udpEchoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	// UDP-сокет клиента: его порт указывается в запросе. Сокет должен
	// слушать, а не быть подключённым: ответы приходят на этот адрес.
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer client.Close()
	clientPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)
	if !portKnown {
		clientPort = 0
	}

	expected := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), clientPort)
	_, _, udpPort := openUDPAssociationWithTarget(t, proxyAddr, expected)

	// Пакет отправляется с заявленного порта.
	client.SetDeadline(time.Now().Add(5 * time.Second))
	header := []byte{0, 0, 0, 1}
	header = append(header, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))
	// Пакет отправляется в сокет пересылки с того же сокета, чей порт
	// заявлен в запросе.
	if _, err := client.WriteToUDP(append(header, "payload"...),
		&net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(udpPort)}); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	buf := make([]byte, 2048)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	if n < 10 {
		t.Fatalf("reply is too short: %d bytes", n)
	}
	if got := string(buf[10:n]); got != "payload" {
		t.Errorf("payload = %q, want %q", got, "payload")
	}
}

// TestServerUDPAssociateWrongSourcePort проверяет, что пакеты с порта,
// отличного от указанного в запросе, отбрасываются.
func TestServerUDPAssociateWrongSourcePort(t *testing.T) {
	echo := udpEchoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	// Заявлен один порт, а пакет отправляется с другого.
	other, err := net.Dial("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	defer other.Close()
	otherPort := uint16(other.LocalAddr().(*net.UDPAddr).Port)

	expected := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), otherPort+1)
	_, _, udpPort := openUDPAssociationWithTarget(t, proxyAddr, expected)
	_ = udpPort

	conn := sendUDPPacket(t, udpPort, echo, "wrong source")
	buf := make([]byte, 2048)
	if _, err := conn.Read(buf); err == nil {
		t.Error("expected no reply: the source does not match the request")
	}
}

// TestServerUDPAssociateSourceFixed проверяет, что при незаданном источнике
// адрес и порт фиксируются по первому пакету и не меняются.
func TestServerUDPAssociateSourceFixed(t *testing.T) {
	echo := udpEchoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	// Запрос без указания источника: нулевой адрес и порт.
	_, _, udpPort := openUDPAssociationWithTarget(t, proxyAddr, netip.AddrPort{})

	bad, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(udpPort)})
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	if _, err := bad.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	// Первый пакет определяет источник.
	first, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer first.Close()
	first.SetDeadline(time.Now().Add(5 * time.Second))
	header := []byte{0, 0, 0, 1}
	header = append(header, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))
	// Пакет отправляется в сокет пересылки, а не напрямую назначению.
	if _, err := first.WriteToUDP(append(header, "first"...),
		&net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(udpPort)}); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := first.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	if got := string(buf[10:n]); got != "first" {
		t.Errorf("payload = %q, want %q", got, "first")
	}

	// Пакет с другого порта отбрасывается: источник уже зафиксирован.
	second, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer second.Close()
	second.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := second.WriteToUDP(append(header, "second"...),
		&net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(udpPort)}); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}
	if _, err := second.Read(buf); err == nil {
		t.Error("expected no reply: the source differs from the first packet")
	}
}

// TestServerUDPIdleKeepsActiveSession проверяет, что активная ассоциация UDP
// не закрывается по истечении таймаута простоя.
//
// Раньше таймаут применялся как предельное время чтения управляющего
// TCP-соединения, поэтому обмен пакетами его не продлевал: ассоциация
// закрывалась, даже если клиент непрерывно обменивался пакетами.
func TestServerUDPIdleKeepsActiveSession(t *testing.T) {
	echo := udpEchoServer(t)

	cfg := defaultConfig()
	cfg.Timeout.IOUDP = 1
	_, proxyAddr := testServer(t, cfg)

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(20 * time.Second))

	_, _, udpPort := openUDPAssociationWithTarget(t, proxyAddr, netip.AddrPort{})
	relay := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(udpPort)}

	header := []byte{0, 0, 0, 1}
	header = append(header, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))

	// Обмен пакетами длится дольше таймаута простоя: каждый ответ
	// подтверждает, что ассоциация жива.
	for i := 0; i < 5; i++ {
		payload := append(append([]byte{}, header...), []byte(fmt.Sprintf("ping-%d", i))...)
		if _, err := client.WriteToUDP(payload, relay); err != nil {
			t.Fatalf("Write UDP: %v", err)
		}

		buf := make([]byte, 2048)
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("Read UDP after %d packets: %v", i+1, err)
		}
		if got := string(buf[10:n]); got != fmt.Sprintf("ping-%d", i) {
			t.Errorf("payload = %q, want %q", got, fmt.Sprintf("ping-%d", i))
		}
		time.Sleep(600 * time.Millisecond)
	}
}

// TestServerUDPIdleClosesInactiveSession проверяет, что ассоциация без
// активности закрывается по истечении таймаута простоя.
func TestServerUDPIdleClosesInactiveSession(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.IOUDP = 1
	srv, proxyAddr := testServer(t, cfg)

	client, reader, _ := openUDPAssociationWithTarget(t, proxyAddr, netip.AddrPort{})
	defer client.Close()
	client.SetDeadline(time.Now().Add(20 * time.Second))

	// Управляющее соединение должно закрыться по простою.
	head := make([]byte, 1)
	if _, err := reader.Read(head); err == nil {
		t.Error("the control connection should have been closed after the idle timeout")
	}

	// Ассоциация не должна оставаться в таблице сервера.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srv.udp.mu.RLock()
		count := len(srv.udp.associations)
		srv.udp.mu.RUnlock()
		if count == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the association is still registered after the idle timeout")
}

// TestServerUDPFragmentsReassembled проверяет, что фрагментированная
// датаграмма собирается сервером и передаётся назначению целиком.
func TestServerUDPFragmentsReassembled(t *testing.T) {
	echo := udpEchoServer(t)
	_, proxyAddr := testServer(t, defaultConfig())

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))

	_, _, udpPort := openUDPAssociationWithTarget(t, proxyAddr, netip.AddrPort{})
	relay := &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(udpPort)}

	// Датаграмма отправляется двумя фрагментами: первый без признака
	// конца, второй — с ним. Номер фрагмента находится в третьем байте
	// заголовка.
	header := []byte{0, 0, 0, 1}
	header = append(header, echo.IP.To4()...)
	header = append(header, byte(echo.Port>>8), byte(echo.Port))

	first := append(append([]byte{}, header[0:2]...), 0x01)
	first = append(first, header[3:]...)
	first = append(first, "первая "...)
	if _, err := client.WriteToUDP(first, relay); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	second := append(append([]byte{}, header[0:2]...), 0x82)
	second = append(second, header[3:]...)
	second = append(second, "вторая"...)
	if _, err := client.WriteToUDP(second, relay); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	// Назначение получает обе части одной датаграммы.
	buf := make([]byte, 2048)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	if n < 10 {
		t.Fatalf("reply is too short: %d bytes", n)
	}
	if got := string(buf[10:n]); got != "первая вторая" {
		t.Errorf("payload = %q, want %q", got, "первая вторая")
	}
}

// bindRequest отправляет запрос BIND и возвращает номер порта
// прослушивания из ответа.
func bindRequest(t *testing.T, proxyAddr string, expected netip.AddrPort) (net.Conn, *bufio.Reader, uint16) {
	t.Helper()
	client, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(client)
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	addr := expected.Addr()
	if !addr.Is4() {
		addr = netip.MustParseAddr("0.0.0.0")
	}
	v4 := addr.As4()
	request := []byte{0x05, 0x02, 0x00, 0x01}
	request = append(request, v4[:]...)
	request = append(request, byte(expected.Port()>>8), byte(expected.Port()))
	if _, err := client.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("reply code = %d, want 0", head[1])
	}
	bound := make([]byte, 6)
	if _, err := io.ReadFull(reader, bound); err != nil {
		t.Fatalf("Read bound address: %v", err)
	}
	return client, reader, binary.BigEndian.Uint16(bound[4:6])
}

// TestServerBindRejectsWrongSource проверяет, что подключение от постороннего
// адреса не принимается, а легитимное подключение проходит.
//
// Иначе посторонний, узнавший номер порта прослушивания, смог бы получить
// данные сессии.
func TestServerBindRejectsWrongSource(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	// Заявлен источник на одном loopback-адресе, а посторонний подключается
	// с другого.
	expected := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 40000)
	client, reader, listenPort := bindRequest(t, proxyAddr, expected)

	// Посторонний подключается с другого адреса и передаёт данные: они не
	// должны попасть в сессию клиента.
	go func() {
		time.Sleep(100 * time.Millisecond)
		c, err := net.DialTCP("tcp",
			&net.TCPAddr{IP: net.IP{127, 0, 0, 2}},
			&net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(listenPort)})
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("intruder"))
		time.Sleep(time.Second)
	}()

	// Легитимное подключение с заявленного адреса принимается.
	go func() {
		time.Sleep(300 * time.Millisecond)
		c, err := net.DialTCP("tcp",
			&net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(expected.Port())},
			&net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: int(listenPort)})
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(100 * time.Millisecond)
		c.Write([]byte("from peer"))
		time.Sleep(time.Second)
	}()

	// Второй ответ сообщает клиенту, где находится противоположная
	// сторона.
	reply := make([]byte, 10)
	if _, err := io.ReadFull(reader, reply); err != nil {
		t.Fatalf("Read second reply: %v", err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("second reply code = %d, want 0", reply[1])
	}
	if reply[3] != byte(socks.AtypIPv4) {
		t.Fatalf("address type = %d, want 1", reply[3])
	}

	// Клиент получает данные легитимной стороны, а не постороннего.
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("Read data: %v", err)
	}
	if got := string(buf[:n]); got != "from peer" {
		t.Errorf("data = %q, want %q", got, "from peer")
	}
}

// TestServerBindZeroTarget проверяет, что при незаявленном источнике
// принимается первое подключение.
func TestServerBindZeroTarget(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	client, reader, listenPort := bindRequest(t, proxyAddr, netip.AddrPort{})

	go func() {
		time.Sleep(100 * time.Millisecond)
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(100 * time.Millisecond)
		c.Write([]byte("from peer"))
		time.Sleep(time.Second)
	}()

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read second reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("second reply code = %d, want 0", head[1])
	}
	_ = client
}

// TestServerUnsupportedCommandReply проверяет, что клиент получает ответ с
// кодом 0x07 на неподдерживаемую команду.
func TestServerUnsupportedCommandReply(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Команда 0x09 не поддерживается.
	conn.Write([]byte{0x05, 0x09, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepCommandNotSupported) {
		t.Errorf("reply code = %d, want %d", head[1], socks.RepCommandNotSupported)
	}
}

// TestServerUnsupportedAddressTypeReply проверяет, что клиент получает ответ
// с кодом 0x08 на неподдерживаемый тип адреса.
func TestServerUnsupportedAddressTypeReply(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	// Тип адреса 0x09 не поддерживается.
	conn.Write([]byte{0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 0})

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepAddressNotSupported) {
		t.Errorf("reply code = %d, want %d", head[1], socks.RepAddressNotSupported)
	}
}

// TestServerUnsupportedCommandV4Reply проверяет, что клиент SOCKS4 получает
// отказ с кодом 91 на неподдерживаемую команду.
func TestServerUnsupportedCommandV4Reply(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Запрос SOCKS4 с неподдерживаемой командой.
	conn.Write([]byte{0x04, 0x09, 0x00, 0x50, 0, 0, 0, 0, 0})

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[0] != 0x00 || reply[1] != 91 {
		t.Errorf("reply = % x, want 00 5b", reply[:2])
	}
}

// TestOrderAddrs проверяет упорядочивание адресов: сначала IPv4, затем
// IPv6, порядок внутри семейства сохраняется.
func TestOrderAddrs(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("192.0.2.2"),
	}
	got := orderAddrs(addrs)
	want := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("address %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// TestOrderAddrsCanonical проверяет, что упорядочивание приводит адреса к
// каноническому виду.
func TestOrderAddrsCanonical(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("::ffff:192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	}
	got := orderAddrs(addrs)
	if len(got) != 2 {
		t.Fatalf("got %v, want 2 addresses", got)
	}
	if got[0].String() != "192.0.2.1" {
		t.Errorf("address 0 = %v, want 192.0.2.1", got[0])
	}
	if got[1].String() != "2001:db8::1" {
		t.Errorf("address 1 = %v, want 2001:db8::1", got[1])
	}
}

// TestDialTargetFallsBackToNextAddress проверяет, что соединение
// устанавливается, даже если первый адрес недоступен.
//
// Имя узла часто разрешается в несколько адресов, и первый из них может
// быть недоступен: тогда соединение должно устанавливаться со следующим.
func TestDialTargetFallsBackToNextAddress(t *testing.T) {
	echo := echoServer(t)
	_, portText, err := net.SplitHostPort(echo)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}

	// Первый адрес недоступен: порт не слушается.
	dead, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	deadAddr := dead.Addr().(*net.TCPAddr)
	dead.Close()

	addresses := []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), uint16(deadAddr.Port)),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
	}

	srv, _ := testServer(t, defaultConfig())
	conn, err := srv.dialTarget(addresses, 5*time.Second, defaultConfig())
	if err != nil {
		t.Fatalf("dialTarget: %v", err)
	}
	defer conn.Close()

	// Соединение установлено с рабочим адресом.
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if host != "127.0.0.1" {
		t.Errorf("connected to %v, want 127.0.0.1", conn.RemoteAddr())
	}
}

// TestPrepareTargetReturnsAllAddresses проверяет, что подготовка назначения
// возвращает все адреса имени, а не только первый.
func TestPrepareTargetReturnsAllAddresses(t *testing.T) {
	srv, _ := testServer(t, defaultConfig())
	srv.resolver = &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"),
	}}

	target := socks.Target{Domain: "localhost", Port: 80}
	plan, err := srv.prepareTarget(target, defaultConfig())
	if err != nil {
		t.Fatalf("prepareTarget: %v", err)
	}
	if len(plan.addrs) != 2 {
		t.Fatalf("addresses = %v, want 2", plan.addrs)
	}
	if plan.host != "localhost" {
		t.Errorf("host = %q, want localhost", plan.host)
	}
	if plan.port != 80 {
		t.Errorf("port = %d, want 80", plan.port)
	}
	// Первый адрес должен быть IPv4: адреса IPv4 предпочтительнее.
	if !plan.addrs[0].Is4() {
		t.Errorf("address 0 = %v, want an IPv4 address", plan.addrs[0])
	}
}

// connectRequest отправляет запрос CONNECT и возвращает код ответа.
func connectRequest(t *testing.T, proxyAddr, target string) byte {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}

	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf: %v", err)
	}
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	return head[1]
}

// TestServerSessionLimit проверяет, что общий предел числа одновременных
// сессий применяется.
func TestServerSessionLimit(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	cfg.MaxSessions = 1
	_, proxyAddr := testServer(t, cfg)

	// Первая сессия устанавливается.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	fmt.Sscanf(portText, "%d", &port)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	conn.Write(request)

	head := make([]byte, 10)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	// Вторая сессия отклоняется: предел достигнут.
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepFailure) {
		t.Errorf("reply code = %d, want %d", code, socks.RepFailure)
	}
}

// TestServerSessionLimitUnlimited проверяет, что нулевой предел не
// ограничивает число сессий.
func TestServerSessionLimitUnlimited(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	cfg.MaxSessions = 0
	_, proxyAddr := testServer(t, cfg)

	// Несколько сессий подряд устанавливаются.
	for i := 0; i < 3; i++ {
		if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepSuccess) {
			t.Fatalf("session %d: reply code = %d, want 0", i, code)
		}
	}
}

// TestServerSessionLimitReload проверяет, что предел применяется при
// перечитывании конфигурации.
func TestServerSessionLimitReload(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	srv, proxyAddr := testServer(t, cfg)

	// Сначала предела нет: сессии устанавливаются.
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", code)
	}

	// Предел вводится перечитыванием конфигурации. Сессия, удерживаемая
	// соединением, занимает единственное место.
	held, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer held.Close()
	held.SetDeadline(time.Now().Add(10 * time.Second))
	heldReader := bufio.NewReader(held)
	held.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(heldReader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	fmt.Sscanf(portText, "%d", &port)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	held.Write(request)
	head := make([]byte, 10)
	if _, err := io.ReadFull(heldReader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	newCfg := defaultConfig()
	newCfg.MaxSessions = 1
	if err := srv.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepFailure) {
		t.Errorf("reply code = %d, want %d", code, socks.RepFailure)
	}
}

// TestServerConnectV4RefusedReply проверяет код ответа при неудачном
// соединении с назначением в SOCKS4.
//
// Спецификация SOCKS4 предусматривает код 91 для любого отказа и любой
// неудачи: коды 92 и 93 зарезервированы за отказами, связанными со службой
// ident, которая не используется.
func TestServerConnectV4RefusedReply(t *testing.T) {
	_, proxyAddr := testServer(t, defaultConfig())

	// Порт, который не слушается.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Запрос CONNECT SOCKS4 к закрытому порту.
	request := []byte{0x04, 0x01, byte(port >> 8), byte(port), 127, 0, 0, 1, 0}
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write request: %v", err)
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if reply[1] != 91 {
		t.Errorf("reply code = %d, want 91", reply[1])
	}
}

// TestServerSocksRuleSessionLimit проверяет, что предел числа сессий
// правила socks действует.
func TestServerSocksRuleSessionLimit(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			MaxSessions: 1},
	}
	_, proxyAddr := testServer(t, cfg)

	// Первая сессия устанавливается и удерживается.
	held, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer held.Close()
	held.SetDeadline(time.Now().Add(10 * time.Second))
	heldReader := bufio.NewReader(held)
	held.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(heldReader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	fmt.Sscanf(portText, "%d", &port)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	held.Write(request)
	head := make([]byte, 10)
	if _, err := io.ReadFull(heldReader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	// Вторая сессия отклоняется: предел правила достигнут.
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", code, socks.RepNotAllowed)
	}
}

// TestServerSocksRuleThrottle проверяет, что ограничение частоты сессий
// правила socks действует.
func TestServerSocksRuleThrottle(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			Throttle: 1, ThrottleInterval: 60},
	}
	_, proxyAddr := testServer(t, cfg)

	// Первый запрос проходит, второй отклоняется.
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", code)
	}
	if code := connectRequest(t, proxyAddr, echo); code != byte(socks.RepNotAllowed) {
		t.Errorf("reply code = %d, want %d", code, socks.RepNotAllowed)
	}
}

// TestConnectTimeout проверяет, что правило переопределяет общий таймаут
// установки соединения.
func TestConnectTimeout(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.Connect = 30

	// Правило без своего таймаута: используется общий.
	if got := connectTimeout(nil, cfg); got != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", got)
	}
	if got := connectTimeout(&config.Rule{}, cfg); got != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", got)
	}

	// Правило со своим таймаутом: используется он.
	rule := &config.Rule{TimeoutConnect: 5}
	if got := connectTimeout(rule, cfg); got != 5*time.Second {
		t.Errorf("timeout = %v, want 5s", got)
	}
}

// TestIOTimeout проверяет, что правило переопределяет общий таймаут простоя.
func TestIOTimeout(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.IO = 120

	if got := ioTimeout(nil, cfg, false); got != 120*time.Second {
		t.Errorf("timeout = %v, want 120s", got)
	}
	if got := ioTimeout(&config.Rule{}, cfg, false); got != 120*time.Second {
		t.Errorf("timeout = %v, want 120s", got)
	}

	rule := &config.Rule{TimeoutIO: 7}
	if got := ioTimeout(rule, cfg, false); got != 7*time.Second {
		t.Errorf("timeout = %v, want 7s", got)
	}
}

// TestIOTimeoutProtocol проверяет, что для каждого протокола берётся свой
// общий таймаут простоя.
func TestIOTimeoutProtocol(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.IO = 120
	cfg.Timeout.IOTCP = 60
	cfg.Timeout.IOUDP = 30

	if got := ioTimeout(nil, cfg, false); got != 60*time.Second {
		t.Errorf("timeout = %v, want 60s", got)
	}
	if got := ioTimeout(nil, cfg, true); got != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", got)
	}

	// Правило переопределяет оба таймаута.
	rule := &config.Rule{TimeoutIO: 7}
	if got := ioTimeout(rule, cfg, false); got != 7*time.Second {
		t.Errorf("timeout = %v, want 7s", got)
	}
	if got := ioTimeout(rule, cfg, true); got != 7*time.Second {
		t.Errorf("timeout = %v, want 7s", got)
	}
}

// TestServerRuleTimeoutIO проверяет, что таймаут простоя правила действует.
//
// Правило с timeout_io задаёт время жизни сессии без передачи данных.
func TestServerRuleTimeoutIO(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	// Общий таймаут простоя не задан: сессия без передачи данных живёт
	// бесконечно.
	cfg.Timeout.IO = 0
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			TimeoutIO: 1},
	}
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	fmt.Sscanf(portText, "%d", &port)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	conn.Write(request)
	head := make([]byte, 10)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	// Сессия без передачи данных закрывается по таймауту правила.
	start := time.Now()
	if _, err := reader.Read(make([]byte, 1)); err == nil {
		t.Error("expected the session to be closed by the timeout")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the session was closed after %v, want about 1s", elapsed)
	}
}

// TestServerRuleTimeoutConnect проверяет, что таймаут установки соединения
// правила действует.
//
// Адрес в пределах сети документации не отвечает: соединение зависает до
// истечения таймаута.
func TestServerRuleTimeoutConnect(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.Connect = 30
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			TimeoutConnect: 1},
	}
	_, proxyAddr := testServer(t, cfg)

	// Запрос CONNECT к адресу, на который никто не отвечает.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	request := []byte{0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x00, 0x50}
	conn.Write(request)

	start := time.Now()
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	elapsed := time.Since(start)

	// Ответ приходит по истечении таймаута правила, а не общего.
	if elapsed > 10*time.Second {
		t.Errorf("the reply came after %v, want about 1s", elapsed)
	}
	if head[1] == byte(socks.RepSuccess) {
		t.Error("the connection should not have been established")
	}
}

// TestServerIdleTimeout проверяет, что общий таймаут простоя timeouts.io
// действует.
//
// Раньше он не работал при передаче через splice(2): предельное время
// чтения не действует, пока чтение выполняется внутри ядра.
func TestServerIdleTimeout(t *testing.T) {
	echo := echoServer(t)

	cfg := defaultConfig()
	cfg.Timeout.IO = 1
	_, proxyAddr := testServer(t, cfg)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	reader := bufio.NewReader(conn)
	conn.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		t.Fatalf("Read method selection: %v", err)
	}
	host, portText, _ := net.SplitHostPort(echo)
	var port uint16
	fmt.Sscanf(portText, "%d", &port)
	ip := net.ParseIP(host).To4()
	request := []byte{0x05, 0x01, 0x00, 0x01}
	request = append(request, ip...)
	request = append(request, byte(port>>8), byte(port))
	conn.Write(request)
	head := make([]byte, 10)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("Read reply: %v", err)
	}
	if head[1] != byte(socks.RepSuccess) {
		t.Fatalf("reply code = %d, want 0", head[1])
	}

	// Сессия без передачи данных закрывается по таймауту простоя.
	start := time.Now()
	if _, err := reader.Read(make([]byte, 1)); err == nil {
		t.Error("expected the session to be closed by the timeout")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("the session was closed after %v, want about 1s", elapsed)
	}
}

// TestServerUDPRuleTimeoutIO проверяет, что таймаут простоя правила действует
// и на сокеты UDP-ассоциации.
//
// Общий таймаут простоя UDP не задан: сокет назначения живёт, пока им
// пользуются. Правило с timeout_io ограничивает время его жизни.
func TestServerUDPRuleTimeoutIO(t *testing.T) {
	echo := udpEchoServer(t)

	cfg := defaultConfig()
	cfg.Timeout.IO = 0
	cfg.Timeout.IOUDP = 0
	cfg.SocksRules = []*config.Rule{
		{Type: config.SocksRule, Action: config.Pass,
			From: config.AnyAddress(), To: config.AnyAddress(),
			FromPort: config.AnyPort(), ToPort: config.AnyPort(),
			TimeoutIO: 1},
	}
	srv, proxyAddr := testServer(t, cfg)

	_, _, udpPort := openUDPAssociation(t, proxyAddr)
	conn := sendUDPPacket(t, udpPort, echo, "ping")
	defer conn.Close()

	// Пакет доходит до назначения и возвращается: обмен работает.
	buf := make([]byte, 2048)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	request, err := socks.ParseUDPRequest(buf[:n])
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if string(request.Data) != "ping" {
		t.Fatalf("payload = %q, want %q", request.Data, "ping")
	}

	// Сокет назначения закрывается по таймауту простоя правила.
	start := time.Now()
	for time.Since(start) < 15*time.Second {
		if udpDestinationCount(srv) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if udpDestinationCount(srv) != 0 {
		t.Error("the destination socket is still alive after the timeout")
	}
}

// udpDestinationCount возвращает число сокетов назначений во всех
// ассоциациях сервера.
func udpDestinationCount(srv *Server) int {
	srv.udp.mu.RLock()
	defer srv.udp.mu.RUnlock()

	count := 0
	for assoc := range srv.udp.associations {
		assoc.mu.Lock()
		count += len(assoc.sockets)
		assoc.mu.Unlock()
	}
	return count
}

// TestDialTargetWithoutTimeout проверяет, что нулевой таймаут не вычисляет
// уже наступивший deadline и не отменяет попытку соединения.
func TestDialTargetWithoutTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	tcpAddr := listener.Addr().(*net.TCPAddr)
	addr, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		t.Fatal("invalid listener address")
	}
	srv, _ := testServer(t, defaultConfig())
	conn, err := srv.dialTarget([]netip.AddrPort{
		netip.AddrPortFrom(addr.Unmap(), uint16(tcpAddr.Port)),
	}, 0, defaultConfig())
	if err != nil {
		t.Fatalf("dialTarget without timeout: %v", err)
	}
	conn.Close()
}

// TestDialTargetUsesServerContext проверяет, что отсутствие числового таймаута
// не отменяет завершение подключения по контексту сервера.
func TestDialTargetUsesServerContext(t *testing.T) {
	srv, _ := testServer(t, defaultConfig())
	srv.cancel()
	_, err := srv.dialTarget([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:9"),
	}, 0, defaultConfig())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dialTarget error = %v, want context.Canceled", err)
	}
}

// TestServerCloseWithPendingBindWithoutTimeout проверяет, что остановка
// закрывает listener, ожидающий участника без предельного времени.
func TestServerCloseWithPendingBindWithoutTimeout(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.Connect = 0
	srv, proxyAddr := testServer(t, cfg)
	_, _, _ = bindRequest(t, proxyAddr, netip.AddrPort{})

	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close is blocked in BIND Accept")
	}
}

// TestServerCloseWithActiveBind проверяет, что принятый участник BIND
// регистрируется и закрывается вместе с управляющим соединением.
func TestServerCloseWithActiveBind(t *testing.T) {
	cfg := defaultConfig()
	cfg.Timeout.IO = 0
	srv, proxyAddr := testServer(t, cfg)
	_, reader, listenPort := bindRequest(t, proxyAddr, netip.AddrPort{})
	peer, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	if err != nil {
		t.Fatalf("Dial peer: %v", err)
	}
	defer peer.Close()
	secondReply := make([]byte, 10)
	if _, err := io.ReadFull(reader, secondReply); err != nil {
		t.Fatalf("Read second reply: %v", err)
	}
	if secondReply[1] != byte(socks.RepSuccess) {
		t.Fatalf("second reply code = %d, want 0", secondReply[1])
	}
	srv.bindMu.Lock()
	pending := len(srv.bindListeners)
	srv.bindMu.Unlock()
	if pending != 0 {
		t.Fatal("accepted BIND listener is still registered")
	}
	if extra, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", listenPort), time.Second); err == nil {
		extra.Close()
		t.Fatal("accepted BIND listener is still open")
	}
	if _, err := peer.Write([]byte("ping")); err != nil {
		t.Fatalf("Write peer: %v", err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 4)); err != nil {
		t.Fatalf("Read relayed data: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close waits for the unregistered BIND peer")
	}
}

func TestConnectFallbackChargesThrottleOnce(t *testing.T) {
	_, port := echoServerPort(t)
	cfg := defaultConfig()
	cfg.SocksRules[0].Throttle = 1
	cfg.SocksRules[0].ThrottleInterval = 60
	srv, proxy := testServer(t, cfg)
	srv.resolver = &staticResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")}}
	if got := connectRequestDomain(t, proxy, "example.test", port); got != byte(socks.RepSuccess) {
		t.Fatalf("fallback failed: %d", got)
	}
	if got := connectRequestDomain(t, proxy, "example.test", port); got != byte(socks.RepNotAllowed) {
		t.Fatalf("next request not throttled: %d", got)
	}
}
