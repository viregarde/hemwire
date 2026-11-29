package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"hemwire/internal/config"
)

func TestUDPResolvedLimit(t *testing.T) {
	cfg := defaultConfig()
	cfg.UDPMaxResolved = 2
	cfg.UDPMaxDestinations = 1
	srv, _ := testServer(t, cfg)
	ip := netip.MustParseAddr("127.0.0.1")
	resolver := &staticResolver{addrs: []netip.Addr{ip}}
	srv.resolver = resolver
	dst := udpEchoServer(t).AddrPort()
	a := &udpAssociation{manager: srv.udp, clientAddr: netip.AddrPortFrom(ip, 1080), resolved: make(map[udpDestination]netip.AddrPort), sockets: make(map[netip.AddrPort]*udpSocket), counter: srv.counters.NewUDPCounter()}
	domain := func(name string, port uint16) udpDestination {
		return udpDestination{domain: name, isDomain: true, addr: netip.AddrPortFrom(netip.IPv4Unspecified(), port)}
	}
	first := domain("first.test", dst.Port())
	blocked := defaultConfig()
	blocked.SocksRules[0].Action = config.Block
	if err := srv.Reload(blocked); err != nil {
		t.Fatal(err)
	}
	if _, err := a.socketFor(first, cfg); !errors.Is(err, errUDPDenied) || len(a.resolved) != 0 {
		t.Fatalf("denied: %v, cache %v", err, a.resolved)
	}
	if err := srv.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	s, err := a.socketFor(first, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.removeSocket(s)
	if _, err := a.socketFor(domain("other-port.test", dst.Port()^1), cfg); err == nil || len(a.resolved) != 1 {
		t.Fatalf("socket limit: %v, cache %v", err, a.resolved)
	}
	if _, err := a.socketFor(domain("alias.test", dst.Port()), cfg); err != nil {
		t.Fatal(err)
	}
	calls := resolver.Calls()
	if _, err := a.socketFor(domain("another.test", dst.Port()), cfg); err == nil || len(a.resolved) != 2 {
		t.Fatalf("pin limit: %v, cache %v", err, a.resolved)
	}
	for _, d := range []udpDestination{first, {addr: netip.AddrPortFrom(ip, dst.Port())}} {
		if got, err := a.socketFor(d, cfg); got != s || err != nil {
			t.Fatalf("existing destination: %v", err)
		}
	}
	if extra := resolver.Calls() - calls; extra != 0 {
		t.Fatalf("extra DNS lookups: %d", extra)
	}
}

func TestUDPConnectDstModes(t *testing.T) {
	for _, connected := range []bool{false, true} {
		t.Run(fmt.Sprint(connected), func(t *testing.T) {
			cfg := defaultConfig()
			cfg.UDPConnectDst = connected
			cfg.External = []string{"127.0.0.2"}
			srv, addr := testServer(t, cfg)
			_, _, port := openUDPAssociation(t, addr)
			client, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			peer := listen()
			other := listen()
			dst := peer.LocalAddr().(*net.UDPAddr)
			writeUDPIPv4(t, client, dst, "request")
			peer.SetReadDeadline(time.Now().Add(time.Second))
			_, src, err := peer.ReadFromUDP(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			if !src.IP.Equal(net.IPv4(127, 0, 0, 2)) {
				t.Fatalf("unexpected UDP source: %s", src)
			}
			var remote net.Addr
			srv.udp.mu.Lock()
			for a := range srv.udp.associations {
				a.mu.Lock()
				for _, s := range a.sockets {
					remote = s.conn.RemoteAddr()
				}
				a.mu.Unlock()
			}
			srv.udp.mu.Unlock()
			if (remote != nil) != connected {
				t.Fatalf("remote = %v, connect_dst = %v", remote, connected)
			}
			if _, err := other.WriteToUDP([]byte("unexpected"), src); err != nil {
				t.Fatal(err)
			}
			if _, err := peer.WriteToUDP([]byte("reply"), src); err != nil {
				t.Fatal(err)
			}
			if got := readUDPData(t, client); got != "reply" {
				t.Fatalf("payload: %q", got)
			}
		})
	}
}
