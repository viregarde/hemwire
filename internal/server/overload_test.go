package server

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// waitConnectionCount ждёт асинхронного изменения числа handlers.
func waitConnectionCount(t *testing.T, srv *Server, want int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.activeConnections.Load() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("active connections = %d, want %d", srv.activeConnections.Load(), want)
}

// TestServerConnectionLimitIncludesHandshake проверяет, что молчащее
// соединение занимает место до завершения согласования, а после закрытия
// место снова доступно.
func TestServerConnectionLimitIncludesHandshake(t *testing.T) {
	cfg := defaultConfig()
	cfg.MaxConnections = 1
	srv, proxyAddr := testServer(t, cfg)

	first, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial first: %v", err)
	}
	defer first.Close()
	waitConnectionCount(t, srv, 1)

	second, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial second: %v", err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection above the limit was accepted")
	}
	if got := srv.activeConnections.Load(); got != 1 {
		t.Fatalf("active connections = %d, want 1", got)
	}

	first.Close()
	waitConnectionCount(t, srv, 0)
	third, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("Dial third: %v", err)
	}
	defer third.Close()
	_ = third.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := third.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("Write greeting: %v", err)
	}
	if _, err := io.ReadFull(third, make([]byte, 2)); err != nil {
		t.Fatalf("connection after release was not served: %v", err)
	}
}

// TestServerAuthLimit проверяет атомарный предел без очереди ожидания и
// применение нулевого предела при reload.
func TestServerAuthLimit(t *testing.T) {
	cfg := defaultConfig()
	cfg.MaxAuth = 1
	srv, _ := testServer(t, cfg)
	if !srv.acquireAuth() {
		t.Fatal("first authentication was rejected")
	}
	if srv.acquireAuth() {
		t.Fatal("second concurrent authentication was accepted")
	}
	srv.releaseAuth()
	if !srv.acquireAuth() {
		t.Fatal("authentication after release was rejected")
	}
	srv.releaseAuth()

	newCfg := defaultConfig()
	newCfg.MaxAuth = 0
	if err := srv.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	for i := 0; i < 10; i++ {
		if !srv.acquireAuth() {
			t.Fatal("unlimited authentication was rejected")
		}
	}
	for i := 0; i < 10; i++ {
		srv.releaseAuth()
	}
	if got := srv.activeAuth.Load(); got != 0 {
		t.Fatalf("active authentications = %d, want 0", got)
	}
}

// TestServerConcurrentCloseStress проверяет барьер Accept/Add/Close/Wait и
// ожидание общего завершения двумя конкурентными вызовами Close.
func TestServerConcurrentCloseStress(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		srv, proxyAddr := testServer(t, defaultConfig())
		clients := make([]net.Conn, 0, 8)
		for i := 0; i < 8; i++ {
			conn, err := net.Dial("tcp", proxyAddr)
			if err != nil {
				t.Fatalf("iteration %d: Dial: %v", iteration, err)
			}
			clients = append(clients, conn)
		}

		errs := make(chan error, 2)
		var closeWG sync.WaitGroup
		closeWG.Add(2)
		for i := 0; i < 2; i++ {
			go func() {
				defer closeWG.Done()
				errs <- srv.Close()
			}()
		}
		for _, conn := range clients {
			conn.Close()
		}
		done := make(chan struct{})
		go func() {
			closeWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d: concurrent Close did not finish", iteration)
		}
		for i := 0; i < 2; i++ {
			if err := <-errs; err != nil {
				t.Fatalf("iteration %d: Close: %v", iteration, err)
			}
		}
		if got := srv.activeConnections.Load(); got != 0 {
			t.Fatalf("iteration %d: active connections = %d, want 0", iteration, got)
		}
	}
}
