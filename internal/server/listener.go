package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// listenerSet — набор прослушивающих сокетов сервера.
//
// Создаётся несколько сокетов, каждый с включённым SO_REUSEPORT, чтобы
// ядро распределяло входящие соединения по доступным процессорам.
//
// Каждый сокет обслуживается своей горутиной, которая принимает соединения и
// передаёт их через общий канал.
type listenerSet struct {
	listeners []net.Listener
	// addresses хранит адреса, для которых созданы слушатели.
	addresses []string
	// accepted передаёт принятые соединения.
	accepted chan net.Conn
	// errs передаёт ошибки циклов принятия.
	errs chan error
	// wg отслеживает горутины принятия.
	wg sync.WaitGroup
	// ctx отменяется при закрытии набора.
	ctx    context.Context
	cancel context.CancelFunc
}

// configListen — описание прослушивающего сокета.
type configListen struct {
	// Address — IP-адрес для прослушивания.
	Address string
	// Port — TCP-порт для прослушивания.
	Port int
	// Protocol — ограничение семейства адресов.
	Protocol string
}

// listen создаёт прослушивающие сокеты.
//
// Число сокетов равно числу процессоров, если конфигурация не задаёт
// другое значение.
func listen(addresses []configListen, workers int, reuseAddr bool) (*listenerSet, error) {
	if workers < 1 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > runtime.NumCPU()*4 {
		workers = runtime.NumCPU() * 4
	}

	ctx, cancel := context.WithCancel(context.Background())
	set := &listenerSet{
		accepted: make(chan net.Conn, len(addresses)*workers),
		errs:     make(chan error, len(addresses)*workers),
		ctx:      ctx,
		cancel:   cancel,
	}
	for _, addr := range addresses {
		network := "tcp"
		if addr.Protocol == "ipv4" {
			network = "tcp4"
		} else if addr.Protocol == "ipv6" {
			network = "tcp6"
		}
		hostPort := net.JoinHostPort(addr.Address, strconv.Itoa(addr.Port))
		for i := 0; i < workers; i++ {
			ln, err := listenOnce(network, hostPort, reuseAddr)
			if err != nil {
				set.Close()
				return nil, fmt.Errorf("listen %s: %w", hostPort, err)
			}
			set.listeners = append(set.listeners, ln)
		}
		set.addresses = append(set.addresses, hostPort)
	}
	if len(set.listeners) == 0 {
		cancel()
		return nil, errors.New("no listening addresses configured")
	}

	// Каждый прослушивающий сокет получает свою горутину, чтобы
	// соединения принимались параллельно.
	for _, ln := range set.listeners {
		set.wg.Add(1)
		go func() {
			defer set.wg.Done()
			set.acceptLoop(ln)
		}()
	}
	return set, nil
}

func (l *listenerSet) acceptLoop(ln net.Listener) {
	const initial = 5 * time.Millisecond
	delay := initial
	for l.ctx.Err() == nil {
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-l.ctx.Done():
					timer.Stop()
					return
				}
				delay = min(delay*2, time.Second)
				continue
			}
			select {
			case l.errs <- fmt.Errorf("accept %s: %w", ln.Addr(), err):
			case <-l.ctx.Done():
			}
			return
		}
		delay = initial
		select {
		case l.accepted <- conn:
		case <-l.ctx.Done():
			conn.Close()
			return
		}
	}
}

// listenOnce создаёт один прослушивающий сокет.
func listenOnce(network, address string, reuseAddr bool) (net.Listener, error) {
	lc := net.ListenConfig{
		// Сокет переводится в неблокирующий режим средой выполнения.
		Control: func(network, address string, c syscall.RawConn) error {
			var controlErr error
			err := c.Control(func(fd uintptr) {
				controlErr = setSocketOptions(int(fd), reuseAddr)
			})
			if err != nil {
				return err
			}
			return controlErr
		},
	}
	return lc.Listen(context.Background(), network, address)
}

// setSocketOptions применяет параметры сокета сервера.
func setSocketOptions(fd int, reuseAddr bool) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, boolToInt(reuseAddr)); err != nil {
		return fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	// SO_REUSEPORT позволяет ядру распределять входящие соединения по
	// прослушивающим сокетам, которые обслуживают разные процессоры.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		return fmt.Errorf("SO_REUSEPORT: %w", err)
	}
	return nil
}

// boolToInt преобразует логическое значение в целое, используемое в
// параметрах сокета.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Addrs возвращает адреса, на которых сервер принимает соединения.
func (l *listenerSet) Addrs() []net.Addr {
	out := make([]net.Addr, 0, len(l.listeners))
	for _, ln := range l.listeners {
		out = append(out, ln.Addr())
	}
	return out
}

// Accept принимает соединение от любого из прослушивающих сокетов.
//
// Вызов блокируется, пока соединение не станет доступным или контекст не
// будет отменён.
func (l *listenerSet) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-l.errs:
		return nil, err
	case conn := <-l.accepted:
		return conn, nil
	}
}

// Close закрывает все прослушивающие сокеты.
//
// Слушатели не удаляются из набора, чтобы параллельный вызов Accept не
// наблюдал изменяющийся срез.
func (l *listenerSet) Close() error {
	l.cancel()
	var firstErr error
	for _, ln := range l.listeners {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.wg.Wait()
	// Все производители завершены: соединения, которые Serve не успел
	// зарегистрировать, остаются только в accepted и должны быть закрыты здесь.
	for {
		select {
		case conn := <-l.accepted:
			_ = conn.Close()
		default:
			return firstErr
		}
	}
}
