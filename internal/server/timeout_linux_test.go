package server

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestApplyTCPFinWait проверяет, что параметр timeouts.tcp_fin_wait
// устанавливается на соединении.
func TestApplyTCPFinWait(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	cfg := defaultConfig()
	cfg.Timeout.TCPFinWait = 30
	applyTCPFinWait(conn, cfg)

	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var value int
	var known bool
	_ = raw.Control(func(fd uintptr) {
		v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_LINGER2)
		if err != nil {
			return
		}
		value = v
		known = true
	})
	if !known {
		t.Skip("the parameter is not supported by the kernel")
	}
	if value != 30 {
		t.Errorf("TCP_LINGER2 = %d, want 30", value)
	}
}

// TestApplyTCPKeepAlive проверяет, что параметр timeouts.tcp_keepalive
// включает проверки живости с заданным периодом.
func TestApplyTCPKeepAlive(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	cfg := defaultConfig()
	cfg.Timeout.TCPKeepAlive = 42
	applyTCPKeepAlive(conn, cfg)

	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var enabled, idle int
	var known bool
	_ = raw.Control(func(fd uintptr) {
		on, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
		if err != nil || on == 0 {
			return
		}
		v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)
		if err != nil {
			return
		}
		enabled, idle, known = on, v, true
	})
	if !known {
		t.Fatal("keepalive was not enabled")
	}
	if enabled != 1 || idle != 42 {
		t.Errorf("SO_KEEPALIVE = %d, TCP_KEEPIDLE = %d, want 1 and 42", enabled, idle)
	}
}

// TestApplyTCPKeepAliveDisabled проверяет, что нулевое значение не включает
// проверки живости.
func TestApplyTCPKeepAliveDisabled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	read := func() int {
		var enabled int
		_ = raw.Control(func(fd uintptr) {
			enabled, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
		})
		return enabled
	}
	before := read()

	cfg := defaultConfig()
	cfg.Timeout.TCPKeepAlive = 0
	applyTCPKeepAlive(conn, cfg)

	if after := read(); after != before {
		t.Errorf("SO_KEEPALIVE = %d, want the original value %d", after, before)
	}
}

// TestApplyTCPFinWaitDisabled проверяет, что нулевое значение оставляет
// настройку ядра без изменений.
//
// Значение по умолчанию задаёт ядро, поэтому сравнивается состояние до и
// после вызова.
func TestApplyTCPFinWaitDisabled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	read := func() (int, bool) {
		var value int
		var known bool
		_ = raw.Control(func(fd uintptr) {
			v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_LINGER2)
			if err != nil {
				return
			}
			value = v
			known = true
		})
		return value, known
	}
	before, known := read()
	if !known {
		t.Skip("the parameter is not supported by the kernel")
	}

	cfg := defaultConfig()
	cfg.Timeout.TCPFinWait = 0
	applyTCPFinWait(conn, cfg)

	after, _ := read()
	if after != before {
		t.Errorf("TCP_LINGER2 = %d, want the original value %d", after, before)
	}
}
