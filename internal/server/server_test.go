package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
	if len(srv.listeners.listeners) == 0 {
		// Сервер создан без прослушивающих сокетов; создаём один.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		srv.listeners = &listenerSet{listeners: []net.Listener{ln}}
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
	io.ReadFull(reader, make([]byte, 6))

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

// TestOrderAddresses проверяет упорядочивание адресов: сначала IPv4, затем
// IPv6, порядок внутри семейства сохраняется.
func TestOrderAddresses(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("2001:db8::1"),
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::2"),
		net.ParseIP("192.0.2.2"),
	}
	got := orderAddresses(ips, 443)
	want := []string{"192.0.2.1:443", "192.0.2.2:443", "[2001:db8::1]:443", "[2001:db8::2]:443"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("address %d = %v, want %v", i, got[i], want[i])
		}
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
	conn, err := srv.dialTarget(addresses, 5*time.Second)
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

// TestResolveTargetReturnsAllAddresses проверяет, что разрешение имени
// возвращает все адреса, а не только первый.
func TestResolveTargetReturnsAllAddresses(t *testing.T) {
	srv, _ := testServer(t, defaultConfig())
	target := socks.Target{Domain: "localhost", Port: 80}
	addresses, err := srv.resolveTarget(target)
	if err != nil {
		t.Skipf("localhost is not resolvable: %v", err)
	}
	if len(addresses) == 0 {
		t.Fatal("no addresses")
	}
	// Первый адрес должен быть IPv4, если система отдаёт оба семейства.
	for _, addr := range addresses {
		if addr.Port() != 80 {
			t.Errorf("port = %d, want 80", addr.Port())
		}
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
