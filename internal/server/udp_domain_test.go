package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
)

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
	for _, payload := range []string{"first", "second"} {
		request := []byte{0, 0, 0, byte(socks.AtypDomain), byte(len(domain))}
		request = append(request, domain...)
		request = append(request, byte(echo.Port>>8), byte(echo.Port))
		request = append(request, payload...)
		if _, err := conn.Write(request); err != nil {
			t.Fatalf("Write UDP: %v", err)
		}

		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("Read UDP reply: %v", err)
		}
		reply, err := socks.ParseUDPRequest(buf[:n])
		if err != nil {
			t.Fatalf("ParseUDPRequest: %v", err)
		}
		if string(reply.Data) != payload {
			t.Fatalf("payload = %q, want %q", reply.Data, payload)
		}
	}
	if resolver.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", resolver.calls)
	}
}
