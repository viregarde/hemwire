// Пакет relay реализует передачу данных установленных сессий.
//
// При передаче между двумя TCP-соединениями на Linux используется
// splice(2), которая переносит данные между сокетами без копирования через
// адресное пространство процесса. На не-Linux платформах данные копируются
// через буферы, взятые из пула.
package relay

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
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

// copyActivity хранит время последнего чтения copy-пути.
type copyActivity struct {
	last atomic.Int64
}

// newCopyActivity создаёт счётчик активности с текущей отметкой времени.
func newCopyActivity() *copyActivity {
	a := &copyActivity{}
	a.last.Store(time.Now().UnixNano())
	return a
}

// touch отмечает фактически прочитанные данные.
func (a *copyActivity) touch() {
	a.last.Store(time.Now().UnixNano())
}

// value возвращает монотонно меняющуюся отметку активности.
func (a *copyActivity) value() uint64 {
	return uint64(a.last.Load())
}

// copyBuffer копирует данные от src к dst через буфер из пула.
// Ручной цикл намеренно скрывает ReaderFrom/WriterTo: иначе стандартная
// библиотека обходит предоставленный буфер на fallback-пути TCPConn.
func copyBuffer(dst io.Writer, src io.Reader, activity *copyActivity) (written int64, err error) {
	buf := bufferPool.Get().(*[]byte)
	defer bufferPool.Put(buf)

	for {
		nr, readErr := src.Read(*buf)
		if nr > 0 {
			if activity != nil {
				activity.touch()
			}
			nw, writeErr := dst.Write((*buf)[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if writeErr != nil {
				return written, writeErr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return written, nil
			}
			return written, readErr
		}
	}
}

// relay копирует данные от src к dst, пока источник не исчерпан.
// Передача без копирования используется только там, где watcher может
// получить активность из ядра; остальные пути идут через буфер из пула.
func relay(dst, src Conn, zeroCopy bool, activity *copyActivity) (int64, error) {
	if zeroCopy {
		d, dok := dst.(TCPConn)
		s, sok := src.(TCPConn)
		if dok && sok {
			return d.ReadFrom(s)
		}
	}
	return copyBuffer(dst, src, activity)
}

// Activity — соединение, умеющее сообщать о счётчиках передачи ядра.
//
// Передача через splice(2) выполняется внутри ядра и не проходит через
// буферы процесса, поэтому обёртка над чтением не видит переданные данные.
// Такие соединения сообщают о них через счётчики ядра.
type Activity interface {
	// Activity возвращает счётчики ядра соединения и признак того, что
	// эти данные доступны.
	Activity() (KernelCounters, bool)
}

// KernelCounters — счётчики передачи TCP-соединения, сообщаемые ядром.
type KernelCounters struct {
	// Received — байты, принятые соединением от противоположной стороны.
	Received uint64
	// Acked — байты, отправленные соединением и подтверждённые другой стороной.
	Acked uint64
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
// Если задан таймаут, сессия закрывается, когда ни одно из направлений не
// передаёт данные дольше этого времени. Односторонняя передача считается
// активностью только своего направления.
//
// Счётчик, если он задан, получает число переданных байт в обоих
// направлениях.
func Relay(client, target Conn, timeout time.Duration, counter Counter) Result {
	var result Result

	// На Linux оба TCP-соединения сохраняют путь splice. На остальных
	// платформах копирование через пул даёт наблюдаемую активность.
	zeroCopy := kernelActivitySupported
	if zeroCopy {
		_, clientTCP := client.(TCPConn)
		_, targetTCP := target.(TCPConn)
		zeroCopy = clientTCP && targetTCP
	}

	// Каждое направление отмечает свою активность отдельно: передача в
	// одну сторону не должна маскировать простой противоположной.
	var toTarget, toClient *copyActivity
	var stopWatch chan struct{}
	if timeout > 0 {
		toTarget = newCopyActivity()
		toClient = newCopyActivity()
		stopWatch = make(chan struct{})
		go watchIdle(client, target, timeout, stopWatch, toTarget, toClient, zeroCopy)
		defer close(stopWatch)
	}

	done := make(chan struct{}, 2)

	go func() {
		n, err := relay(target, client, zeroCopy, toTarget)
		result.BytesToTarget = n
		result.ErrTarget = err
		if counter != nil {
			counter.AddIn(n)
		}
		if err != nil {
			// Не-EOF ошибка не является штатным half-close: второе направление
			// закрывается, чтобы Relay не ждал его бесконечно.
			_ = client.Close()
			_ = target.Close()
		} else {
			_ = target.CloseWrite()
		}
		done <- struct{}{}
	}()

	go func() {
		n, err := relay(client, target, zeroCopy, toClient)
		result.BytesToClient = n
		result.ErrClient = err
		if counter != nil {
			counter.AddOut(n)
		}
		if err != nil {
			_ = client.Close()
			_ = target.Close()
		} else {
			_ = client.CloseWrite()
		}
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

// directionWatch хранит отметку последнего изменения активности одного
// направления передачи.
type directionWatch struct {
	// last — последнее наблюденное значение счётчика направления.
	last uint64
	// lastChange — время последнего изменения счётчика.
	lastChange time.Time
	// known — счётчик наблюдался хотя бы один раз.
	known bool
}

// observe обновляет отметку направления и сообщает, простаивает ли оно
// не меньше заданного времени.
func (d *directionWatch) observe(current uint64, now time.Time, timeout time.Duration) bool {
	if !d.known || current != d.last {
		d.known = true
		d.last = current
		d.lastChange = now
		return false
	}
	return now.Sub(d.lastChange) >= timeout
}

// watchIdle закрывает соединения сессии, если данные не передаются дольше
// заданного времени ни в одном из направлений. Для splice используются
// счётчики ядра, а для copy-пути — отметки фактических чтений. Один ticker
// обслуживает оба направления.
//
// Активность направления — это принятые байты источника плюс подтверждённые
// байты приёмника: односторонняя передача продлевает только своё направление,
// а сессия закрывается, когда простаивают оба.
func watchIdle(client, target Conn, timeout time.Duration, stop <-chan struct{}, toTarget, toClient *copyActivity, zeroCopy bool) {
	interval := timeout / 4
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var dirTarget, dirClient directionWatch

	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			var currentTarget, currentClient uint64
			if zeroCopy {
				ct, cc, ok := directionActivity(client, target)
				if ok {
					currentTarget, currentClient = ct, cc
				} else {
					// Сбой TCP_INFO не должен пожизненно продлевать сессию.
					currentTarget, currentClient = dirTarget.last, dirClient.last
				}
			} else {
				currentTarget, currentClient = toTarget.value(), toClient.value()
			}
			idleTarget := dirTarget.observe(currentTarget, now, timeout)
			idleClient := dirClient.observe(currentClient, now, timeout)
			if idleTarget && idleClient {
				// Close разблокирует как splice, так и обычное чтение.
				_ = client.Close()
				_ = target.Close()
				return
			}
		}
	}
}

// directionActivity возвращает счётчики активности обоих направлений:
// клиент→назначение и назначение→клиент. Возвращает false, если счётчики
// недоступны хотя бы у одного соединения.
func directionActivity(client, target Conn) (toTarget, toClient uint64, ok bool) {
	ca, ok := client.(Activity)
	if !ok {
		return 0, 0, false
	}
	ta, ok := target.(Activity)
	if !ok {
		return 0, 0, false
	}
	cc, ok := ca.Activity()
	if !ok {
		return 0, 0, false
	}
	tc, ok := ta.Activity()
	if !ok {
		return 0, 0, false
	}
	return cc.Received + tc.Acked, tc.Received + cc.Acked, true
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
	return copyBuffer(w.Conn, r, nil)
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
		return copyBuffer(w.TCPConn, r, nil)
	}
}
