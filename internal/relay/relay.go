// Пакет relay реализует передачу данных установленных сессий.
//
// При передаче между двумя TCP-соединениями на Linux используется
// splice(2), которая переносит данные между сокетами без копирования через
// адресное пространство процесса. Там, где splice недоступна, данные
// копируются через буферы, взятые из пула.
package relay

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// bufferSize — размер буферов, используемых при копировании данных.
const bufferSize = 32 * 1024

// bufferPool хранит буферы, используемые для копирования данных.
var bufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, bufferSize)
		return &buf
	},
}

// Conn — соединение, данные которого можно перенаправлять.
type Conn interface {
	io.ReadWriteCloser
	// SetReadDeadline устанавливает предельное время для чтения.
	SetReadDeadline(t time.Time) error
	// CloseWrite закрывает сторону записи соединения, если она есть.
	CloseWrite() error
	// LocalAddr возвращает локальный адрес соединения.
	LocalAddr() net.Addr
}

// Result содержит результат перенаправления данных.
type Result struct {
	// BytesToClient — число байт, отправленных клиенту.
	BytesToClient int64
	// BytesToTarget — число байт, отправленных назначению.
	BytesToTarget int64
	// ErrClient — ошибка, завершившая передачу клиенту.
	ErrClient error
	// ErrTarget — ошибка, завершившая передачу назначению.
	ErrTarget error
}

// TCPConn — соединение, поддерживающее передачу без копирования.
type TCPConn interface {
	Conn
	// ReadFrom переносит данные от источника в соединение с помощью
	// splice(2), если источник это поддерживает.
	ReadFrom(r io.Reader) (int64, error)
}

// Direction описывает направление передачи.
type Direction int

const (
	// ToClient — передача данных клиенту.
	ToClient Direction = iota
	// ToTarget — передача данных назначению.
	ToTarget
)

// copyBuffer копирует данные от src к dst через буфер из пула.
func copyBuffer(dst io.Writer, src io.Reader) (int64, error) {
	buf := bufferPool.Get().(*[]byte)
	defer bufferPool.Put(buf)
	return io.CopyBuffer(dst, src, *buf)
}

// relay копирует данные от src к dst, пока источник не исчерпан.
//
// Передача без копирования используется, если оба соединения её
// поддерживают.
func relay(dst, src Conn) (int64, error) {
	// TCP-соединение может читать из другого TCP-соединения без
	// копирования данных через пользовательское пространство.
	if d, ok := dst.(TCPConn); ok {
		if s, ok := src.(TCPConn); ok {
			return d.ReadFrom(s)
		}
	}
	return copyBuffer(dst, src)
}

// Activity — соединение, умеющее сообщать о переданных байтах.
//
// Передача через splice(2) выполняется внутри ядра и не проходит через
// буферы процесса, поэтому обёртка над чтением не видит переданные данные.
// Такие соединения сообщают о них через счётчики ядра.
type Activity interface {
	// Activity возвращает число байтов, переданных соединением, и признак
	// того, что эти данные доступны.
	Activity() (uint64, bool)
}

// Counter подсчитывает байты сессии.
type Counter interface {
	// AddIn учитывает байты, полученные от клиентов.
	AddIn(n int64)
	// AddOut учитывает байты, отправленные клиентам.
	AddOut(n int64)
}

// Relay копирует данные в обоих направлениях, пока оба не закрыты.
//
// Соединение с клиентом закрывается по завершении передачи. Соединение с
// назначением также закрывается, если только оно не было закрыто
// противоположной стороной.
//
// Если задан таймаут, он задаёт максимальное время простоя сессии; предельное
// время обоих соединений обновляется, пока сессия активна.
//
// Счётчик, если он задан, получает число переданных байт в обоих
// направлениях.
func Relay(client, target Conn, timeout time.Duration, counter Counter) Result {
	var result Result

	// Таймаут простоя обновляется, пока сессия активна.
	stopRefresh := make(chan struct{})
	if timeout > 0 {
		go refreshDeadlines(client, target, timeout, stopRefresh)
		defer close(stopRefresh)
	}

	// Сторож следит за передачей данных: предельное время чтения не
	// действует, пока чтение выполняется внутри splice(2), поэтому простой
	// сессии определяется по счётчикам ядра.
	stopWatch := make(chan struct{})
	if timeout > 0 {
		go watchIdle(client, target, timeout, stopWatch)
		defer close(stopWatch)
	}

	done := make(chan struct{}, 2)

	go func() {
		n, err := relay(target, client)
		result.BytesToTarget = n
		result.ErrClient = err
		if counter != nil {
			counter.AddIn(n)
		}
		// Сообщаем назначению, что больше данных не будет.
		_ = target.CloseWrite()
		done <- struct{}{}
	}()

	go func() {
		n, err := relay(client, target)
		result.BytesToClient = n
		result.ErrTarget = err
		if counter != nil {
			counter.AddOut(n)
		}
		// Сообщаем клиенту, что больше данных не будет.
		_ = client.CloseWrite()
		done <- struct{}{}
	}()

	// Ждём завершения обоих направлений. Затем соединения закрываются,
	// что освобождает ресурсы сессии.
	<-done
	<-done
	_ = client.Close()
	_ = target.Close()

	return result
}

// watchIdle закрывает соединения сессии, если данные не передаются дольше
// заданного времени.
//
// Передача через splice(2) выполняется внутри ядра, поэтому предельное
// время чтения не срабатывает, пока чтение блокировано. Наблюдение за
// счётчиками ядра позволяет заметить простой независимо от способа
// передачи.
func watchIdle(client, target Conn, timeout time.Duration, stop <-chan struct{}) {
	interval := timeout / 4
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var last uint64
	var known bool
	lastChange := time.Now()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			current, ok := sessionActivity(client, target)
			if !ok {
				// Счётчики недоступны: простой определяется предельным
				// временем чтения.
				continue
			}
			if !known || current != last {
				known = true
				last = current
				lastChange = time.Now()
				continue
			}
			if time.Since(lastChange) >= timeout {
				// Закрытие разблокирует чтение внутри splice(2).
				_ = client.Close()
				_ = target.Close()
				return
			}
		}
	}
}

// sessionActivity возвращает суммарное число переданных байтов сессии.
//
// Возвращает false, если счётчики недоступны.
func sessionActivity(conns ...Conn) (uint64, bool) {
	var total uint64
	known := false
	for _, conn := range conns {
		a, ok := conn.(Activity)
		if !ok {
			continue
		}
		value, ok := a.Activity()
		if !ok {
			continue
		}
		total += value
		known = true
	}
	return total, known
}

// refreshDeadlines поддерживает предельное время соединений с запасом
// относительно текущего, чтобы сессия с простоем закрывалась по истечении
// таймаута.
func refreshDeadlines(client, target Conn, timeout time.Duration, stop <-chan struct{}) {
	interval := timeout / 3
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			deadline := time.Now().Add(timeout)
			_ = client.SetReadDeadline(deadline)
			_ = target.SetReadDeadline(deadline)
		}
	}
}

// ErrClosed возвращается, когда соединение закрыто.
var ErrClosed = errors.New("connection closed")

// wrapConn приводит net.Conn к интерфейсу Conn.
//
// Метод CloseWrite доступен только у соединений, поддерживающих полузакрытие;
// для остальных он ничего не делает.
type wrapConn struct {
	net.Conn
}

// Wrap приводит соединение к интерфейсу Conn.
//
// TCP-соединение сохраняет свою природу, чтобы передача между двумя
// TCP-соединениями могла использовать splice(2).
func Wrap(c net.Conn) Conn {
	if tc, ok := c.(*net.TCPConn); ok {
		return &wrapTCPConn{TCPConn: tc}
	}
	return &wrapConn{Conn: c}
}

// CloseWrite закрывает сторону записи соединения.
func (w *wrapConn) CloseWrite() error {
	if cw, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ReadFrom переносит данные от источника в соединение с помощью splice(2),
// если источник это поддерживает.
func (w *wrapConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.Conn.(interface {
		ReadFrom(io.Reader) (int64, error)
	}); ok {
		return rf.ReadFrom(r)
	}
	return copyBuffer(w.Conn, r)
}

// wrapTCPConn приводит TCP-соединение к интерфейсу Conn.
//
// Тип сохраняет методы TCP-соединения, необходимые для передачи без
// копирования.
type wrapTCPConn struct {
	*net.TCPConn
}

// CloseWrite закрывает сторону записи соединения.
func (w *wrapTCPConn) CloseWrite() error {
	return w.TCPConn.CloseWrite()
}

// ReadFrom переносит данные от источника в соединение с помощью splice(2).
//
// Источник тоже должен быть TCP-соединением, иначе данные копируются через
// буфер.
func (w *wrapTCPConn) ReadFrom(r io.Reader) (int64, error) {
	switch src := r.(type) {
	case *wrapTCPConn:
		return w.TCPConn.ReadFrom(src.TCPConn)
	case *net.TCPConn:
		return w.TCPConn.ReadFrom(src)
	default:
		return copyBuffer(w.TCPConn, r)
	}
}
