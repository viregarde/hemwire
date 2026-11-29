package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestBindAdvertisedEndpointAfterNegotiation(t *testing.T) {
	for _, version := range []byte{4, 5} {
		t.Run(fmt.Sprintf("SOCKS%d", version), func(t *testing.T) {
			t.Parallel()
			cfg := defaultConfig()
			cfg.Timeout.Negotiate, cfg.Timeout.Connect = 1, 10
			_, proxy := testServer(t, cfg)
			c, err := net.Dial("tcp4", proxy)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(6 * time.Second))
			request := []byte{4, 2, 0, 0, 0, 0, 0, 0, 0}
			if version == 5 {
				if _, err := c.Write([]byte{5, 1, 0}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
					t.Fatal(err)
				}
				request = []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}
			}
			if _, err := c.Write(request); err != nil {
				t.Fatal(err)
			}
			readEndpoint := func() netip.AddrPort {
				t.Helper()
				n, ip, port, success := 8, 4, 2, byte(90)
				if version == 5 {
					n, port, success = 10, 8, 0
				}
				buf := make([]byte, n)
				if _, err := io.ReadFull(c, buf); err != nil {
					t.Fatal(err)
				}
				if buf[1] != success {
					t.Fatalf("unexpected BIND status: %x", buf)
				}
				return netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[ip:ip+4])), binary.BigEndian.Uint16(buf[port:]))
			}
			bound := readEndpoint()
			if bound.Addr() != tcpAddrPort(c.RemoteAddr()).Addr() || bound.Port() == 0 {
				t.Fatalf("unexpected advertised endpoint: %v", bound)
			}
			time.Sleep(1200 * time.Millisecond)
			peer, err := net.DialTimeout("tcp4", bound.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if got := readEndpoint(); got != tcpAddrPort(peer.LocalAddr()) {
				t.Fatalf("second endpoint = %s, peer = %s", got, peer.LocalAddr())
			}
		})
	}
}

func TestRoutePrefersKernelSource(t *testing.T) {
	cfg := defaultConfig()
	cfg.ExternalRotation = "route"
	cfg.External = []string{"::1", "127.0.0.2", "127.0.0.1"}
	dst := netip.MustParseAddrPort("127.0.0.1:1080")
	got, err := externalAddress(context.Background(), dst, cfg)
	if err != nil || got != dst.Addr() {
		t.Fatalf("route source = %v, %v; want %v", got, err, dst.Addr())
	}
	cfg.External = []string{"::1"}
	if _, err := externalAddress(context.Background(), dst, cfg); err == nil {
		t.Error("route accepted an incompatible address family")
	}
}
