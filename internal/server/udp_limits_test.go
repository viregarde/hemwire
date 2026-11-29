package server

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"hemwire/internal/socks"
)

// writeUDPIPv4 отправляет SOCKS UDP-запрос через уже установленный источник.
func writeUDPIPv4(t *testing.T, conn net.Conn, dst *net.UDPAddr, payload string) {
	t.Helper()
	request := []byte{0, 0, 0, byte(socks.AtypIPv4)}
	request = append(request, dst.IP.To4()...)
	request = append(request, byte(dst.Port>>8), byte(dst.Port))
	request = append(request, payload...)
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}
}

// readUDPData читает и проверяет полезную нагрузку SOCKS UDP-ответа.
func readUDPData(t *testing.T, conn net.Conn) string {
	t.Helper()
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read UDP: %v", err)
	}
	reply, err := socks.ParseUDPRequest(buf[:n])
	if err != nil {
		t.Fatalf("ParseUDPRequest: %v", err)
	}
	return string(reply.Data)
}

// TestServerUDPPerAssociationDestinationLimit проверяет ограничение числа
// назначений без блокировки уже существующего назначения.
func TestServerUDPPerAssociationDestinationLimit(t *testing.T) {
	firstEcho := udpEchoServer(t)
	secondEcho := udpEchoServer(t)
	cfg := defaultConfig()
	cfg.UDPMaxDestinations = 1
	srv, proxyAddr := testServer(t, cfg)
	_, _, relayPort := openUDPAssociation(t, proxyAddr)

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", relayPort))
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	writeUDPIPv4(t, conn, firstEcho, "first")
	if got := readUDPData(t, conn); got != "first" {
		t.Fatalf("payload = %q, want first", got)
	}

	writeUDPIPv4(t, conn, secondEcho, "over limit")
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 2048)); err == nil {
		t.Fatal("destination above the association limit received a reply")
	} else {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("Read over-limit reply: %v, want timeout", err)
		}
	}
	if got := udpDestinationCount(srv); got != 1 {
		t.Fatalf("destination count = %d, want 1", got)
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	writeUDPIPv4(t, conn, firstEcho, "existing")
	if got := readUDPData(t, conn); got != "existing" {
		t.Fatalf("existing destination payload = %q", got)
	}
}

// TestServerUDPGlobalSocketLimitReleased проверяет глобальный лимит и его
// освобождение после закрытия ассоциации.
func TestServerUDPGlobalSocketLimitReleased(t *testing.T) {
	firstEcho := udpEchoServer(t)
	secondEcho := udpEchoServer(t)
	cfg := defaultConfig()
	cfg.UDPMaxSockets = 1
	srv, proxyAddr := testServer(t, cfg)

	firstControl, _, firstRelay := openUDPAssociation(t, proxyAddr)
	secondControl, _, secondRelay := openUDPAssociation(t, proxyAddr)
	defer secondControl.Close()
	first, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", firstRelay))
	if err != nil {
		t.Fatalf("Dial first UDP: %v", err)
	}
	defer first.Close()
	second, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", secondRelay))
	if err != nil {
		t.Fatalf("Dial second UDP: %v", err)
	}
	defer second.Close()

	_ = first.SetDeadline(time.Now().Add(3 * time.Second))
	writeUDPIPv4(t, first, firstEcho, "first")
	if got := readUDPData(t, first); got != "first" {
		t.Fatalf("payload = %q", got)
	}
	_ = second.SetDeadline(time.Now().Add(250 * time.Millisecond))
	writeUDPIPv4(t, second, secondEcho, "limited")
	if _, err := second.Read(make([]byte, 2048)); err == nil {
		t.Fatal("socket above the global limit received a reply")
	}
	if got := srv.udp.activeSockets.Load(); got != 1 {
		t.Fatalf("active sockets = %d, want 1", got)
	}

	firstControl.Close()
	deadline := time.Now().Add(2 * time.Second)
	for srv.udp.activeSockets.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.udp.activeSockets.Load(); got != 0 {
		t.Fatalf("active sockets after close = %d, want 0", got)
	}

	_ = second.SetDeadline(time.Now().Add(3 * time.Second))
	writeUDPIPv4(t, second, secondEcho, "after release")
	if got := readUDPData(t, second); got != "after release" {
		t.Fatalf("payload after release = %q", got)
	}
}
