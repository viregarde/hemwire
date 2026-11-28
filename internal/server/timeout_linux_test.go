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
