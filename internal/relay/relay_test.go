package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// startServer запускает TCP-сервер, выполняющий указанный обработчик для
// каждого принятого соединения.
func startServer(t *testing.T, handler func(net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handler(c)
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// echoServer запускает сервер, возвращающий всё полученное.
//
// Данные отправляются обратно по тому же соединению, поэтому их снова
// получает противоположная сторона перенаправления.
func echoServer(t *testing.T) (string, func()) {
	t.Helper()
	return startServer(t, func(c net.Conn) {
		io.Copy(c, c)
	})
}

// sourceServer запускает сервер, отправляющий заданные данные каждому
// подключившемуся клиенту.
//
// Данные отправляются с небольшой задержкой, чтобы к моменту их прихода
// перенаправление уже работало.
func sourceServer(t *testing.T, payload []byte) (string, func()) {
	t.Helper()
	return startServer(t, func(c net.Conn) {
		time.Sleep(50 * time.Millisecond)
		c.Write(payload)
		// Держим соединение открытым, чтобы перенаправление не увидело
		// конец потока слишком рано.
		io.Copy(io.Discard, c)
	})
}

// recordingServer запускает сервер, записывающий полученные данные.
//
// Записанные данные отправляются в канал функции сразу по прибытии.
func recordingServer(t *testing.T) (string, func(), <-chan []byte) {
	t.Helper()
	received := make(chan []byte, 16)
	addr, stop := startServer(t, func(c net.Conn) {
		buf := make([]byte, 64*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				received <- data
			}
			if err != nil {
				return
			}
		}
	})
	return addr, stop, received
}

// readAll собирает данные из канала, пока не будет получено указанное
// число байт.
func readAll(ch <-chan []byte, size int) []byte {
	out := make([]byte, 0, size)
	for len(out) < size {
		data, ok := <-ch
		if !ok {
			break
		}
		out = append(out, data...)
	}
	return out
}

// TestRelayCopiesDataToTarget проверяет, что данные клиента без изменений
// доходят до назначения.
//
// Клиент записывает данные, эхо-сервер клиента отправляет их обратно, а
// перенаправление передаёт их назначению.
func TestRelayCopiesDataToTarget(t *testing.T) {
	echo, stopEcho := echoServer(t)
	defer stopEcho()
	record, stopRecord, received := recordingServer(t)
	defer stopRecord()

	client, err := net.Dial("tcp", echo)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	target, err := net.Dial("tcp", record)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	go Relay(Wrap(client), Wrap(target), 0, nil)

	payload := []byte("hello proxy")
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case data := <-received:
		if !bytes.Equal(data, payload) {
			t.Errorf("target received %q, want %q", data, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the target did not receive the data")
	}
}

// TestRelayCopiesDataToClient проверяет, что данные назначения без
// изменений доходят до клиента.
//
// Сервер-источник отправляет данные назначению, а перенаправление передаёт
// их клиенту.
func TestRelayCopiesDataToClient(t *testing.T) {
	payload := []byte("hello world")
	source, stopSource := sourceServer(t, payload)
	defer stopSource()

	// Клиент является противоположной стороной сервера-источника, поэтому
	// он получает перенаправляемые данные.
	client, err := net.Dial("tcp", source)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	sink, stopSink := startServer(t, func(c net.Conn) {
		io.Copy(io.Discard, c)
	})
	defer stopSink()

	target, err := net.Dial("tcp", sink)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	go Relay(Wrap(client), Wrap(target), 0, nil)

	buf := make([]byte, len(payload))
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(buf, payload) {
		t.Errorf("client received %q, want %q", buf, payload)
	}
}

// TestRelayUsesSplice проверяет передачу между двумя TCP-соединениями,
// которая на Linux использует splice(2).
func TestRelayUsesSplice(t *testing.T) {
	echo, stopEcho := echoServer(t)
	defer stopEcho()
	record, stopRecord, received := recordingServer(t)
	defer stopRecord()

	client, err := net.Dial("tcp", echo)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	target, err := net.Dial("tcp", record)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	go Relay(Wrap(client), Wrap(target), 0, nil)

	payload := []byte("splice")
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case data := <-received:
		if !bytes.Equal(data, payload) {
			t.Errorf("target received %q, want %q", data, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the target did not receive the data")
	}
}

// TestRelayPropagatesHalfClose проверяет, что конец потока назначения
// доходит до клиента.
func TestRelayPropagatesHalfClose(t *testing.T) {
	client, clientPeer := tcpBenchPair(t)
	target, targetPeer := tcpBenchPair(t)
	defer clientPeer.Close()
	defer targetPeer.Close()
	deadline := time.Now().Add(5 * time.Second)
	clientPeer.SetDeadline(deadline)
	targetPeer.SetDeadline(deadline)
	done := make(chan Result, 1)
	go func() { done <- Relay(Wrap(client), Wrap(target), 0, nil) }()

	if err := targetPeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := clientPeer.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("half-close: n=%d, err=%v", n, err)
	}
	if _, err := clientPeer.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(targetPeer, buf[:]); err != nil || buf[0] != 'x' {
		t.Fatalf("reverse direction: %q, %v", buf, err)
	}
	if err := clientPeer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.ErrClient != nil || r.ErrTarget != nil {
			t.Fatalf("Relay: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Relay did not stop")
	}
}

// TestRelayLargeTransfer проверяет передачу большого объёма данных.
func TestRelayLargeTransfer(t *testing.T) {
	echo, stopEcho := echoServer(t)
	defer stopEcho()
	record, stopRecord, received := recordingServer(t)
	defer stopRecord()

	client, err := net.Dial("tcp", echo)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	target, err := net.Dial("tcp", record)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i)
	}

	go Relay(Wrap(client), Wrap(target), 0, nil)

	go func() {
		client.Write(payload)
	}()

	done := make(chan []byte, 1)
	go func() {
		done <- readAll(received, len(payload))
	}()

	select {
	case data := <-done:
		if len(data) != len(payload) {
			t.Fatalf("target received %d bytes, want %d", len(data), len(payload))
		}
		for i := range data {
			if data[i] != payload[i] {
				t.Fatalf("payload mismatch at offset %d: got %d, want %d", i, data[i], payload[i])
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the target did not receive the data")
	}
}

// TestRelayCountsBytes проверяет, что число переданных байт сообщается
// счётчику.
func TestRelayCountsBytes(t *testing.T) {
	echo, stopEcho := echoServer(t)
	defer stopEcho()
	record, stopRecord, received := recordingServer(t)
	defer stopRecord()

	client, err := net.Dial("tcp", echo)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	target, err := net.Dial("tcp", record)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer target.Close()

	counter := &testCounter{}
	go Relay(Wrap(client), Wrap(target), 0, counter)

	payload := []byte("0123456789")
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the target did not receive the data")
	}

	// Счётчик обновляется по завершении направления, поэтому нужно
	// дождаться конца потока клиента.
	client.(*net.TCPConn).CloseWrite()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if counter.inbound() == int64(len(payload)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := counter.inbound(); got != int64(len(payload)) {
		t.Errorf("bytes in = %d, want %d", got, len(payload))
	}
}

// testCounter подсчитывает байты сессии.
type testCounter struct {
	mu  sync.Mutex
	in  int64
	out int64
}

// AddIn учитывает байты, полученные от клиентов.
func (c *testCounter) AddIn(n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.in += n
}

// AddOut учитывает байты, отправленные клиентам.
func (c *testCounter) AddOut(n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out += n
}

// inbound возвращает число байт, полученных от клиентов.
func (c *testCounter) inbound() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.in
}

// TestRelayIdleTimeout проверяет, что сессия без передачи данных закрывается
// по таймауту простоя.
//
// Таймаут не может опираться на предельное время чтения: при передаче через
// splice(2) чтение выполняется внутри ядра и не прерывается дедлайном.
func TestRelayIdleTimeout(t *testing.T) {
	addr, stop := startServer(t, func(c net.Conn) {
		// Сервер молчит: данных нет.
		time.Sleep(10 * time.Second)
		c.Close()
	})
	defer stop()

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	target, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial target: %v", err)
	}
	defer target.Close()

	client.SetDeadline(time.Now().Add(10 * time.Second))
	target.SetDeadline(time.Now().Add(10 * time.Second))

	start := time.Now()
	Relay(Wrap(client), Wrap(target), time.Second, nil)
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Errorf("the session lasted %v, want about 1s", elapsed)
	}
}

// TestRelayActiveSessionNotClosed проверяет, что сессия с непрерывной
// передачей данных не закрывается сторожем простоя.
func TestRelayActiveSessionNotClosed(t *testing.T) {
	addr, stop := startServer(t, func(c net.Conn) {
		// Непрерывная передача данных в течение трёх секунд.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.Write([]byte("data"))
			time.Sleep(50 * time.Millisecond)
		}
		c.Close()
	})
	defer stop()

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	target, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial target: %v", err)
	}
	defer target.Close()

	client.SetDeadline(time.Now().Add(10 * time.Second))
	target.SetDeadline(time.Now().Add(10 * time.Second))

	start := time.Now()
	Relay(Wrap(client), Wrap(target), time.Second, nil)
	elapsed := time.Since(start)

	// Передача шла три секунды: сторож не должен был закрыть сессию
	// досрочно.
	if elapsed < 2*time.Second {
		t.Errorf("the session lasted %v, want about 3s", elapsed)
	}
}

// TestRelayCopyIdleTimeout проверяет таймаут на пути копирования без
// поддержки счётчиков ядра. net.Pipe также не имеет splice fast path.
func TestRelayCopyIdleTimeout(t *testing.T) {
	client, clientPeer := net.Pipe()
	target, targetPeer := net.Pipe()
	defer clientPeer.Close()
	defer targetPeer.Close()

	done := make(chan Result, 1)
	start := time.Now()
	go func() {
		done <- Relay(Wrap(client), Wrap(target), 200*time.Millisecond, nil)
	}()
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("copy session lasted %v, want about 200ms", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("copy session did not expire")
	}
}

// TestRelayOneWayTrafficKeepsSession проверяет, что непрерывная передача
// только в одном направлении удерживает сессию: активное направление не
// считается простаивающим.
func TestRelayOneWayTrafficKeepsSession(t *testing.T) {
	addr, stop := startServer(t, func(c net.Conn) {
		// Передача только клиенту в течение трёх секунд; клиент молчит.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c.Write([]byte("data"))
			time.Sleep(50 * time.Millisecond)
		}
		c.Close()
	})
	defer stop()

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	// Клиент только читает: обратное направление простаивает всё время.
	sinkDone := make(chan struct{})
	go func() {
		io.Copy(io.Discard, client)
		close(sinkDone)
	}()

	// Второй конец перенаправления — молчащий сервер записи.
	targetAddr, stopTarget := startServer(t, func(c net.Conn) {
		io.Copy(io.Discard, c)
	})
	defer stopTarget()
	target, err := net.Dial("tcp", targetAddr)
	if err != nil {
		t.Fatalf("Dial target: %v", err)
	}
	defer target.Close()

	start := time.Now()
	Relay(Wrap(client), Wrap(target), time.Second, nil)
	elapsed := time.Since(start)
	<-sinkDone

	if elapsed < 2*time.Second {
		t.Errorf("the session lasted %v, want about 3s: one-way traffic must keep it alive", elapsed)
	}
}

// TestRelayBothDirectionsIdleClosed проверяет, что сессия закрывается,
// когда оба направления простаивают, даже если ранее передача была активной.
func TestRelayBothDirectionsIdleClosed(t *testing.T) {
	addr, stop := startServer(t, func(c net.Conn) {
		// Короткий обмен, затем молчание с обеих сторон.
		c.Write([]byte("hello"))
		io.Copy(io.Discard, c)
	})
	defer stop()

	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	target, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial target: %v", err)
	}
	defer target.Close()

	client.SetDeadline(time.Now().Add(10 * time.Second))
	target.SetDeadline(time.Now().Add(10 * time.Second))

	start := time.Now()
	Relay(Wrap(client), Wrap(target), time.Second, nil)
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Errorf("the session lasted %v, want about 1s of idle", elapsed)
	}
}

// TestDirectionWatchTracksDirectionsIndependently проверяет отметки простоя
// направлений: активность одного не сбрасывает таймер другого.
func TestDirectionWatchTracksDirectionsIndependently(t *testing.T) {
	var a, b directionWatch
	start := time.Now()
	timeout := time.Second

	if a.observe(1, start, timeout) || b.observe(1, start, timeout) {
		t.Fatal("first observation must not report idle")
	}
	// Направление a активно, b молчит.
	if a.observe(2, start.Add(2*time.Second), timeout) {
		t.Fatal("active direction reported idle")
	}
	if !b.observe(1, start.Add(2*time.Second), timeout) {
		t.Fatal("silent direction must report idle")
	}
	// Активность b не воскрешает простой a, если a снова молчит.
	if !a.observe(2, start.Add(4*time.Second), timeout) {
		t.Fatal("direction a must stay idle")
	}
	if b.observe(3, start.Add(4*time.Second), timeout) {
		t.Fatal("active direction b reported idle")
	}
}

// readErrorConn возвращает заданную не-EOF ошибку из первого чтения.
type readErrorConn struct {
	net.Conn
	err error
}

func (c *readErrorConn) Read([]byte) (int, error) {
	return 0, c.err
}

// TestRelayStopsBothDirectionsOnError проверяет, что ошибка одного направления
// не оставляет Relay ожидающим бесконечное чтение второго.
func TestRelayStopsBothDirectionsOnError(t *testing.T) {
	client, clientPeer := net.Pipe()
	target, targetPeer := net.Pipe()
	defer clientPeer.Close()
	defer targetPeer.Close()
	injected := errors.New("injected read error")

	done := make(chan Result, 1)
	go func() {
		done <- Relay(Wrap(&readErrorConn{Conn: client, err: injected}), Wrap(target), 0, nil)
	}()
	select {
	case result := <-done:
		if !errors.Is(result.ErrTarget, injected) {
			t.Fatalf("ErrTarget = %v, want injected error", result.ErrTarget)
		}
	case <-time.After(time.Second):
		t.Fatal("Relay waits for the second direction after a fatal error")
	}
}
