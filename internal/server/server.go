// Пакет server реализует SOCKS-сервер hemwire.
//
// Сервер принимает соединения клиентов, оценивает правила контроля доступа
// и перенаправляет данные к запрошенному назначению.
package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hemwire/internal/auth/htpasswd"
	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
	"hemwire/internal/stats"
)

// Server — работающий SOCKS-сервер.
//
// Конфигурацию сервера можно заменить во время работы, что позволяет
// перечитать файл конфигурации, не разрывая уже установленные сессии.
type Server struct {
	// cfg хранит конфигурацию сервера.
	cfg atomic.Pointer[config.Config]
	// rules хранит правила конфигурации.
	rules atomic.Pointer[ruleSet]
	// passwords хранит учётные данные конфигурации.
	passwords atomic.Pointer[htpasswd.File]

	// logger — журнал работы сервера.
	logger *logging.Logger
	// counters собирает статистику сервера.
	counters *stats.Stats

	// listeners — прослушивающие сокеты сервера.
	listeners *listenerSet

	// ctx отменяется при остановке сервера.
	ctx    context.Context
	cancel context.CancelFunc

	// wg отслеживает работающие сессии.
	wg sync.WaitGroup

	// connMu защищает список соединений.
	connMu sync.Mutex
	// conns — соединения активных сессий: клиентские и соединения с
	// назначениями. При остановке сервера они закрываются, чтобы сессии
	// завершились, а не ждали бесконечно.
	conns map[net.Conn]struct{}

	// activeSessions — число одновременных сессий.
	activeSessions atomic.Int64
	// maxSessions — предел числа одновременных сессий. Ноль означает, что
	// ограничения нет.
	maxSessions atomic.Int64

	// udp отслеживает активные UDP-ассоциации.
	udp *udpManager

	// closed сообщает, был ли сервер закрыт.
	closed atomic.Bool
}

// Options — параметры сервера.
type Options struct {
	// Config — конфигурация сервера.
	Config *config.Config
	// Logger — журнал работы сервера. Если он равен nil, используется
	// регистратор по умолчанию.
	Logger *logging.Logger
	// Workers — число прослушивающих сокетов на каждый адрес. Если
	// значение равно нулю, используется число процессоров.
	Workers int
}

// New создаёт сервер с указанными параметрами.
//
// До вызова Serve сервер не слушает ни одного сокета.
func New(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("no configuration given")
	}
	logger := opts.Logger
	if logger == nil {
		logger = logging.NewDefault()
	}

	srv := &Server{
		logger:   logger,
		counters: stats.New(),
		conns:    make(map[net.Conn]struct{}),
	}
	srv.ctx, srv.cancel = context.WithCancel(context.Background())

	if err := srv.applyConfig(opts.Config); err != nil {
		return nil, err
	}

	if opts.Workers > 0 {
		listeners, err := listen(configListenFrom(opts.Config), opts.Workers, opts.Config.ReuseAddr)
		if err != nil {
			return nil, err
		}
		srv.listeners = listeners
	} else {
		srv.listeners = &listenerSet{}
	}

	srv.udp = newUDPManager(srv)
	return srv, nil
}

// applyConfig публикует конфигурацию и относящиеся к ней объекты.
func (s *Server) applyConfig(cfg *config.Config) error {
	rules := newRuleSet(cfg)

	passwords, err := s.loadPasswords(cfg)
	if err != nil {
		return err
	}

	s.cfg.Store(cfg)
	s.rules.Store(rules)
	s.passwords.Store(passwords)
	// Предел сессий применяется сразу: перечитывание конфигурации не
	// должно оставлять сервер со старым ограничением.
	s.maxSessions.Store(int64(cfg.MaxSessions))
	return nil
}

// loadPasswords загружает учётные данные конфигурации.
func (s *Server) loadPasswords(cfg *config.Config) (*htpasswd.File, error) {
	files := cfg.PasswordFiles
	if len(files) == 0 {
		return htpasswd.New(), nil
	}
	loaded, err := htpasswd.LoadFiles(files)
	if err != nil {
		return nil, err
	}
	for _, warning := range loaded.Warnings() {
		s.logger.Warn("htpasswd warning", "file", strings.Join(loaded.Sources(), ","), "warning", warning)
	}
	return loaded, nil
}

// Reload заменяет конфигурацию сервера.
//
// Уже установленные сессии это не затрагивает.
func (s *Server) Reload(cfg *config.Config) error {
	if err := s.applyConfig(cfg); err != nil {
		return err
	}
	s.logger.Info("configuration reloaded", "path", cfg.Path)
	return nil
}

// Config возвращает конфигурацию сервера.
func (s *Server) Config() *config.Config {
	return s.cfg.Load()
}

// Stats возвращает статистику сервера.
func (s *Server) Stats() *stats.Stats {
	return s.counters
}

// Logger возвращает регистратор сервера.
func (s *Server) Logger() *logging.Logger {
	return s.logger
}

// Serve принимает соединения, пока контекст не отменён или сервер не
// закрыт.
func (s *Server) Serve(ctx context.Context) error {
	if len(s.listeners.listeners) == 0 {
		// Сервер создан без прослушивающих сокетов; вызывающий код должен
		// добавить их самостоятельно.
		return errors.New("no listening sockets")
	}

	for {
		conn, err := s.listeners.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || s.closed.Load() {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logger.Error("accept failed", "error", err.Error())
			continue
		}

		s.counters.Connection()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

// Close останавливает сервер и ждёт завершения сессий.
//
// Новые соединения перестают приниматься, а установленные сессии закрываются:
// иначе сервер ждал бы окончания сессий, которые могут длиться бесконечно.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.cancel()
	err := s.listeners.Close()
	s.udp.close()
	s.closeConns()
	s.wg.Wait()
	return err
}

// closeConns закрывает соединения активных сессий.
func (s *Server) closeConns() {
	s.connMu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.connMu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
}

// trackConn добавляет соединение в список активных сессий.
func (s *Server) trackConn(conn net.Conn) {
	s.connMu.Lock()
	s.conns[conn] = struct{}{}
	s.connMu.Unlock()
}

// untrackConn убирает соединение из списка активных сессий.
func (s *Server) untrackConn(conn net.Conn) {
	s.connMu.Lock()
	delete(s.conns, conn)
	s.connMu.Unlock()
}

// closeTracked закрывает соединение и убирает его из списка активных
// сессий.
func (s *Server) closeTracked(conn net.Conn) {
	s.untrackConn(conn)
	_ = conn.Close()
}

// handle обслуживает одно клиентское соединение.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()

	cfg := s.cfg.Load()

	// Время состояния FIN-WAIT-2 задаётся для всех соединений сессии.
	applyTCPFinWait(conn, cfg)
	remote, _ := netip.AddrFromSlice(conn.RemoteAddr().(*net.TCPAddr).IP)
	remote = remote.Unmap()
	local, _ := netip.AddrFromSlice(conn.LocalAddr().(*net.TCPAddr).IP)
	local = local.Unmap()
	remotePort := uint16(conn.RemoteAddr().(*net.TCPAddr).Port)

	// Клиентские правила решают, может ли клиент общаться с сервером.
	s.trackConn(conn)
	defer s.untrackConn(conn)

	// Снимок правил используется и для оценки, и для резервирования места:
	// после перечитывания конфигурации счётчики относятся к прежним
	// правилам, и освобождать место нужно в них же.
	rules := s.rules.Load()

	// Клиентские правила решают, может ли клиент общаться с сервером.
	decision := rules.matchClient(remote, remotePort, local)
	if !decision.Allowed {
		s.counters.RuleBlock()
		s.logger.Warn("client blocked", "client", remote.String(), "rule", ruleDescription(decision.Rule))
		return
	}
	if !rules.acquire(decision.Rule) {
		s.counters.RuleBlock()
		s.logger.Warn("client rejected by session limit", "client", remote.String(),
			"rule", ruleDescription(decision.Rule))
		return
	}
	defer rules.release(decision.Rule)

	// Согласование ограничено по времени, чтобы молчащий клиент не мог
	// занимать сессию бесконечно.
	if timeout := cfg.Timeout.NegotiateDuration(); timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	reader := bufio.NewReaderSize(conn, 8192)

	version, err := peekVersion(reader)
	if err != nil {
		s.logger.Debug("failed to read the protocol version", "client", remote.String(), "error", err.Error())
		return
	}

	switch version {
	case socks.Version5:
		s.handleV5(conn, reader, remote, remotePort, cfg)
	case socks.Version4:
		s.handleV4(conn, reader, remote, remotePort, cfg)
	default:
		s.logger.Debug("unknown protocol version", "client", remote.String(), "version", version)
	}
}

// peekVersion читает первый байт соединения, чтобы определить версию
// протокола.
func peekVersion(reader *bufio.Reader) (int, error) {
	b, err := reader.Peek(1)
	if err != nil {
		return 0, err
	}
	switch b[0] {
	case 0x05:
		return socks.Version5, nil
	case 0x04:
		return socks.Version4, nil
	default:
		return 0, fmt.Errorf("unknown protocol version %d", b[0])
	}
}

// ruleDescription возвращает краткое описание правила.
func ruleDescription(rule *config.Rule) string {
	if rule == nil {
		return "none"
	}
	return rule.String()
}

// acquireSession резервирует место для сессии.
//
// Возвращает false, если достигнут предел числа одновременных сессий.
// Предел, равный нулю, означает отсутствие ограничения. Счётчик
// обновляется сравнением и заменой, поэтому обслуживание сессий не
// требует блокировок.
func (s *Server) acquireSession() bool {
	limit := s.maxSessions.Load()
	if limit <= 0 {
		s.activeSessions.Add(1)
		return true
	}
	for {
		current := s.activeSessions.Load()
		if current >= limit {
			return false
		}
		if s.activeSessions.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

// releaseSession возвращает место сессии.
func (s *Server) releaseSession() {
	s.activeSessions.Add(-1)
}
