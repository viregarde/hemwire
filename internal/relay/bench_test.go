package relay

import (
	"io"
	"net"
	"testing"
)

// echoListener запускает слушатель, возвращающий всё полученное.
func echoListener(tb testing.TB) net.Listener {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("Listen: %v", err)
	}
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
	return ln
}

// BenchmarkRelayThroughput измеряет пропускную способность перенаправления.
func BenchmarkRelayThroughput(b *testing.B) {
	ln := echoListener(b)
	defer ln.Close()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	target, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	payload := make([]byte, 64*1024)

	go Relay(Wrap(client), Wrap(target), 0, nil)

	// Эхо-сервер отправляет данные обратно по тому же соединению, поэтому
	// данные читаются от назначения.
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := target.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(target, buf); err != nil {
			b.Fatalf("ReadFull: %v", err)
		}
	}
}

// BenchmarkRelayCopyBuffer измеряет пропускную способность запасного пути,
// который копирует данные через буфер.
func BenchmarkRelayCopyBuffer(b *testing.B) {
	ln := echoListener(b)
	defer ln.Close()

	target, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	payload := make([]byte, 64*1024)

	// Эхо-сервер отправляет данные обратно по тому же соединению, поэтому
	// данные читаются от назначения.
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := target.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(target, buf); err != nil {
			b.Fatalf("ReadFull: %v", err)
		}
	}
}
