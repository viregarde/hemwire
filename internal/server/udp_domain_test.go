package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
)

// TestUDPSourceMismatchWarnsOnce проверяет, что флуд пакетов с чужого
// источника пишет предупреждение один раз, а остальные отказы учитываются
// счётчиком.
func TestUDPSourceMismatchWarnsOnce(t *testing.T) {
	// Журнал пишется во временный файл: число записей проверяется по нему.
	dir := t.TempDir()
	logger, err := logging.New(logging.Options{
		Level: logging.LevelInfo, File: dir + "/test.log", FileFormat: logging.FormatJSON,
	})
	if err != nil {
		t.Fatalf("New logger: %v", err)
	}
	defer logger.Close()

	srv, err := New(Options{Config: defaultConfig(), Logger: logger, Workers: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Close() })

	ip := netip.MustParseAddr("127.0.0.1")
	a := &udpAssociation{
		manager:  srv.udp,
		expected: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), 5000),
		counter:  srv.counters.NewUDPCounter(),
	}
	from := netip.AddrPortFrom(ip, 4000)
	const packets = 100
	for i := 0; i < packets; i++ {
		if a.allowsSource(from) {
			t.Fatal("a foreign source was accepted")
		}
	}
	if got := srv.counters.Snapshot().RuleBlocks; got != packets {
		t.Fatalf("RuleBlocks = %d, want %d", got, packets)
	}
	data, err := os.ReadFile(dir + "/test.log")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if got := strings.Count(string(data), "udp source mismatch"); got != 1 {
		t.Fatalf("warnings = %d, want 1", got)
	}
}

// delayedResolver возвращает адреса после заданной задержки, имитируя
// медленный DNS.
type delayedResolver struct {
	addrs []netip.Addr
	delay time.Duration
	calls atomic.Int64
}

func (r *delayedResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	select {
	case <-time.After(r.delay):
		return r.addrs, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestServerUDPSlowDNSDoesNotBlockOtherDestinations проверяет, что медленное
// разрешение нового домена не задерживает пакеты к уже известным назначениям
// той же ассоциации.
func TestServerUDPSlowDNSDoesNotBlockOtherDestinations(t *testing.T) {
	echo := udpEchoServer(t)
	echoIP, ok := netip.AddrFromSlice(echo.IP)
	if !ok {
		t.Fatal("invalid UDP echo address")
	}
	resolver := &delayedResolver{addrs: []netip.Addr{echoIP.Unmap()}, delay: 700 * time.Millisecond}

	srv, err := New(Options{
		Config: defaultConfig(), Logger: logging.NewDiscard(), Workers: 1, Resolver: resolver,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	proxyAddr := srv.listeners.listeners[0].Addr().String()
	_, _, relayPort := openUDPAssociation(t, proxyAddr)

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", relayPort))
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Пакет к новому домену запускает фоновое разрешение.
	const domain = "slow.example"
	request := []byte{0, 0, 0, byte(socks.AtypDomain), byte(len(domain))}
	request = append(request, domain...)
	request = append(request, byte(echo.Port>>8), byte(echo.Port))
	request = append(request, "domain"...)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	// Пакет по прямому адресу должен получить ответ, не дожидаясь DNS.
	start := time.Now()
	writeUDPIPv4(t, conn, echo, "direct")
	if got := readUDPData(t, conn); got != "direct" {
		t.Fatalf("payload = %q, want direct", got)
	}
	if elapsed := time.Since(start); elapsed >= resolver.delay {
		t.Fatalf("direct packet took %v, DNS delay is %v: the read loop must not wait for DNS", elapsed, resolver.delay)
	}

	// После завершения разрешения домен работает.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("Write UDP: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		reply, err := socks.ParseUDPRequest(buf[:n])
		if err != nil {
			t.Fatalf("ParseUDPRequest: %v", err)
		}
		if string(reply.Data) != "domain" {
			t.Fatalf("payload = %q, want domain", reply.Data)
		}
		return
	}
	t.Fatal("the domain was never resolved")
}

// TestServerUDPDomainResolvedOnce проверяет, что повторный пакет к тому же
// домену и порту использует закреплённый адрес, а не новый DNS-запрос.
func TestServerUDPDomainResolvedOnce(t *testing.T) {
	echo := udpEchoServer(t)
	echoIP, ok := netip.AddrFromSlice(echo.IP)
	if !ok {
		t.Fatal("invalid UDP echo address")
	}
	blockedIP := netip.MustParseAddr("192.0.2.7")
	resolver := &staticResolver{addrs: []netip.Addr{blockedIP, echoIP.Unmap()}}

	cfg := defaultConfig()
	blocked := *cfg.SocksRules[0]
	blocked.Action, blocked.To = config.Block, config.Address{Kind: config.KindIP, Addr: blockedIP}
	cfg.SocksRules = append([]*config.Rule{&blocked}, cfg.SocksRules...)
	srv, err := New(Options{
		Config: cfg, Logger: logging.NewDiscard(), Workers: 1, Resolver: resolver,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	proxyAddr := srv.listeners.listeners[0].Addr().String()
	_, _, relayPort := openUDPAssociation(t, proxyAddr)

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", relayPort))
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	const domain = "Example.COM."
	// Домен разрешается в фоне: первые пакеты могут быть отброшены,
	// поэтому отправка повторяется до получения ответа.
	request := []byte{0, 0, 0, byte(socks.AtypDomain), byte(len(domain))}
	request = append(request, domain...)
	request = append(request, byte(echo.Port>>8), byte(echo.Port))
	request = append(request, "first"...)
	buf := make([]byte, 2048)
	deadline := time.Now().Add(3 * time.Second)
	var reply *socks.UDPRequest
	for time.Now().Before(deadline) {
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("Write UDP: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		reply, err = socks.ParseUDPRequest(buf[:n])
		if err != nil {
			t.Fatalf("ParseUDPRequest: %v", err)
		}
		break
	}
	if reply == nil {
		t.Fatal("no reply for the resolved domain")
	}
	if string(reply.Data) != "first" {
		t.Fatalf("payload = %q, want %q", reply.Data, "first")
	}

	// Повторный пакет использует закреплённый адрес без нового DNS-запроса.
	request = request[:len(request)-len("first")]
	request = append(request, "second"...)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP reply: %v", err)
	}
	reply, err = socks.ParseUDPRequest(buf[:n])
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	if string(reply.Data) != "second" {
		t.Fatalf("payload = %q, want %q", reply.Data, "second")
	}
	if calls := resolver.Calls(); calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls)
	}
}
