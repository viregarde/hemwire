package relay

import (
	"io"
	"net"
	"testing"
	"time"
)

// tcpBenchPair создаёт одну пару соединённых TCP-сокетов.
func tcpBenchPair(tb testing.TB) (net.Conn, net.Conn) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := ln.Accept()
		accepted <- acceptResult{conn: conn, err: err}
	}()

	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		tb.Fatalf("Dial: %v", err)
	}
	select {
	case result := <-accepted:
		if result.err != nil {
			peer.Close()
			tb.Fatalf("Accept: %v", result.err)
		}
		return result.conn, peer
	case <-time.After(5 * time.Second):
		peer.Close()
		tb.Fatal("Accept timeout")
		return nil, nil
	}
}

// genericBenchConn скрывает *net.TCPConn, чтобы принудительно выбрать copy path.
type genericBenchConn struct {
	net.Conn
}

// benchmarkRelay передаёт данные только от клиента назначению. Буфер выделен
// до запуска таймера, а SetBytes учитывает ровно один проход через Relay.
func benchmarkRelay(b *testing.B, forceCopy bool) {
	client, clientPeer := tcpBenchPair(b)
	target, targetPeer := tcpBenchPair(b)

	clientConn := Wrap(client)
	targetConn := Wrap(target)
	if forceCopy {
		clientConn = Wrap(&genericBenchConn{Conn: client})
		targetConn = Wrap(&genericBenchConn{Conn: target})
	}

	relayDone := make(chan Result, 1)
	go func() { relayDone <- Relay(clientConn, targetConn, 0, nil) }()
	sinkDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, targetPeer)
		close(sinkDone)
	}()

	b.Cleanup(func() {
		_ = clientPeer.Close()
		_ = targetPeer.Close()
		select {
		case <-relayDone:
		case <-time.After(5 * time.Second):
			b.Error("Relay did not stop")
		}
		select {
		case <-sinkDone:
		case <-time.After(5 * time.Second):
			b.Error("sink did not stop")
		}
	})

	payload := make([]byte, 64*1024)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := clientPeer.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
	b.StopTimer()
}

// BenchmarkRelayThroughput измеряет однонаправленную передачу через TCP fast path.
func BenchmarkRelayThroughput(b *testing.B) {
	benchmarkRelay(b, false)
}

// BenchmarkRelayCopyBuffer измеряет тот же объём через принудительный copy path.
func BenchmarkRelayCopyBuffer(b *testing.B) {
	benchmarkRelay(b, true)
}
