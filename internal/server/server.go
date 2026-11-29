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
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"hemwire/internal/config"
	"hemwire/internal/logging"
	"hemwire/internal/socks"
	"hemwire/internal/stats"
)

// sessionCounter — закреплённые счётчики одной сессии.
type sessionCounter = stats.SessionCounter

// runtimeConfig — одно неизменяемое поколение рабочей конфигурации.
// Все объекты публикуются одним указателем, чтобы одно согласование не
// комбинировало правила и учётные данные разных версий.
type runtimeConfig struct {
	cfg         *config.Config
	rules       *ruleSet
	credentials *credentialSet
}

// Server — работающий SOCKS-сервер.
//
// Конфигурацию сервера можно заменить во время работы, что позволяет
// перечитать файл конфигурации, не разрывая уже установленные сессии.
type Server struct {
	// state хранит текущее поколение конфигурации, правил и учётных данных.
	state atomic.Pointer[runtimeConfig]

	// logger — журнал работы сервера.
	logger *logging.Logger
	// counters собирает статистику сервера.
	counters *stats.Stats

	// listeners — прослушивающие сокеты сервера.
	listeners *listenerSet

	// ctx отменяется при остановке сервера.
	ctx    context.Context
	cancel context.CancelFunc

	// wg отслеживает работающие handlers клиентских соединений.
	wg sync.WaitGroup

	// connShards — сегментированный реестр соединений активных сессий:
	// клиентских и соединений с назначениями. Сегменты убирают общий
	// мьютекс с пути приёма соединений. При остановке сервера соединения
	// закрываются, чтобы сессии завершились, а не ждали бесконечно.
	connShards [connShardCount]connShard
	// bindMu защищает слушатели ожидающих участников BIND.
	bindMu sync.Mutex
	// bindListeners — слушатели ожидающих участников BIND.
	bindListeners map[net.Listener]struct{}

	// activeSessions — число одновременных сессий.
	activeSessions atomic.Int64
	// maxSessions — предел числа одновременных сессий. Ноль означает, что
	// ограничения нет.
	maxSessions atomic.Int64
	// activeConnections и maxConnections ограничивают все handlers, включая
	// ожидающие согласование соединения.
	activeConnections atomic.Int64
	maxConnections    atomic.Int64
	// activeAuth и maxAuth ограничивают дорогие проверки учётных данных.
	activeAuth atomic.Int64
	maxAuth    atomic.Int64

	// udp отслеживает активные UDP-ассоциации.
	udp *udpManager

	// resolver преобразует имена узлов в адреса. Поле позволяет подменять
	// преобразователь в тестах, не меняя глобальное состояние.
	resolver Resolver
	// resolveGroup дедуплицирует одновременные разрешения одного имени.
	resolveGroup resolveGroup

	// closed сообщает, был ли сервер закрыт.
	closed atomic.Bool
	// closeDone завершает ожидание повторных и конкурентных вызовов Close.
	closeDone chan struct{}
	// closeErr публикуется закрытием closeDone.
	closeErr error
}

// connShardCount — число сегментов реестра соединений. Степень двойки
// позволяет выбирать сегмент маской.
const connShardCount = 64

// connShard — один сегмент реестра соединений.
type connShard struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// Разделитель исключает false sharing соседних сегментов.
	_ [32]byte
}

// shardForConn выбирает сегмент соединения по его удалённому адресу.
// Порт клиента даёт достаточное рассеивание без аллокаций.
func (s *Server) shardForConn(conn net.Conn) *connShard {
	var key uint16
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		key = uint16(addr.Port)
	}
	return &s.connShards[key&(connShardCount-1)]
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
	// Resolver — преобразователь имён. Если значение равно nil,
	// используется системный преобразователь.
	Resolver Resolver
}

// New создаёт сервер с указанными параметрами.
//
// Прослушивающие сокеты открываются до сброса привилегий.
func New(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("no configuration given")
	}
	logger := opts.Logger
	if logger == nil {
		logger = logging.NewDefault()
	}

	srv := &Server{
		logger:        logger,
		counters:      stats.New(),
		bindListeners: make(map[net.Listener]struct{}),
		resolver:      opts.Resolver,
		closeDone:     make(chan struct{}),
	}
	for i := range srv.connShards {
		srv.connShards[i].conns = make(map[net.Conn]struct{})
	}
	srv.ctx, srv.cancel = context.WithCancel(context.Background())

	if err := srv.applyConfig(opts.Config); err != nil {
		srv.cancel()
		return nil, err
	}

	listeners, err := listen(configListenFrom(opts.Config), opts.Workers, opts.Config.ReuseAddr, srv.accept)
	if err != nil {
		srv.cancel()
		return nil, err
	}
	srv.listeners = listeners

	srv.udp = newUDPManager(srv)
	srv.udp.socketLimit.Store(int64(opts.Config.UDPMaxSockets))
	return srv, nil
}

// applyConfig публикует конфигурацию и относящиеся к ней объекты.
func (s *Server) applyConfig(cfg *config.Config) error {
	var previous *ruleSet
	if state := s.state.Load(); state != nil {
		previous = state.rules
	}
	rules := nextRuleSet(cfg, previous)

	credentials, err := loadCredentials(cfg, s.logger)
	if err != nil {
		return err
	}

	s.state.Store(&runtimeConfig{cfg: cfg, rules: rules, credentials: credentials})
	if s.udp != nil {
		s.udp.socketLimit.Store(int64(cfg.UDPMaxSockets))
	}
	// Предел сессий применяется сразу: перечитывание конфигурации не
	// должно оставлять сервер со старым ограничением.
	s.maxSessions.Store(int64(cfg.MaxSessions))
	s.maxConnections.Store(int64(cfg.MaxConnections))
	s.maxAuth.Store(int64(cfg.MaxAuth))
	return nil
}

// Reload заменяет конфигурацию сервера.
//
// Уже установленные сессии это не затрагивает.
func (s *Server) Reload(cfg *config.Config) error {
	if !slices.Equal(s.Config().Listen, cfg.Listen) {
		return errors.New("changing listen requires a restart")
	}
	if err := s.applyConfig(cfg); err != nil {
		return err
	}
	s.logger.Info("configuration reloaded", "path", cfg.Path)
	return nil
}

// Config возвращает конфигурацию сервера.
func (s *Server) Config() *config.Config {
	return s.state.Load().cfg
}

// Stats возвращает статистику сервера.
func (s *Server) Stats() *stats.Stats {
	return s.counters
}

// Logger возвращает регистратор сервера.
func (s *Server) Logger() *logging.Logger {
	return s.logger
}

// Serve ожидает завершения работы сервера: контекста, остановки или
// фатальной ошибки цикла принятия. Соединения обслуживаются горутинами
// прослушивающих сокетов.
func (s *Server) Serve(ctx context.Context) error {
	if len(s.listeners.listeners) == 0 {
		// Сервер создан без прослушивающих сокетов; вызывающий код должен
		// добавить их самостоятельно.
		return errors.New("no listening sockets")
	}

	err := s.listeners.Wait(ctx)
	if ctx.Err() != nil || s.closed.Load() {
		return nil
	}
	return err
}

// accept учитывает принятое соединение и запускает его обработчик.
// Вызывается горутинами прослушивающих сокетов.
func (s *Server) accept(conn net.Conn) {
	s.counters.Connection()
	s.startHandler(conn)
}

// Close останавливает сервер и ждёт завершения сессий.
//
// Новые соединения перестают приниматься, а установленные сессии закрываются:
// иначе сервер ждал бы окончания сессий, которые могут длиться бесконечно.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		<-s.closeDone
		return s.closeErr
	}
	defer close(s.closeDone)
	s.cancel()
	err := s.listeners.Close()
	s.udp.close()
	s.closeResources()
	s.wg.Wait()
	s.closeErr = err
	return err
}

// closeResources закрывает все зарегистрированные соединения и слушатели BIND.
// Закрытие выполняется под мьютексом сегмента: регистрация проверяет closed
// под тем же мьютексом, поэтому после начала закрытия сегмента новое
// соединение в него не попадёт и не переживёт остановку.
func (s *Server) closeResources() {
	for i := range s.connShards {
		sh := &s.connShards[i]
		sh.mu.Lock()
		for conn := range sh.conns {
			_ = conn.Close()
			delete(sh.conns, conn)
		}
		sh.mu.Unlock()
	}

	s.bindMu.Lock()
	listeners := make([]net.Listener, 0, len(s.bindListeners))
	for listener := range s.bindListeners {
		listeners = append(listeners, listener)
	}
	s.bindMu.Unlock()
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

// startHandler регистрирует соединение и запускает его обработчик.
// Add выполняется под тем же mutex сегмента, который проверяет closed:
// после начала закрытия новый Add не может конкурировать с финальным Wait.
func (s *Server) startHandler(conn net.Conn) bool {
	if s.closed.Load() {
		_ = conn.Close()
		return false
	}
	sh := s.shardForConn(conn)
	sh.mu.Lock()
	if s.closed.Load() {
		sh.mu.Unlock()
		_ = conn.Close()
		return false
	}
	if !s.acquireConnection() {
		sh.mu.Unlock()
		_ = conn.Close()
		return false
	}
	sh.conns[conn] = struct{}{}
	s.wg.Add(1)
	sh.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer s.untrackConn(conn)
		defer s.releaseConnection()
		s.handle(conn)
	}()
	return true
}

// trackConn добавляет соединение в список активных сессий.
// Возвращает false и закрывает соединение, если сервер уже остановлен.
func (s *Server) trackConn(conn net.Conn) bool {
	sh := s.shardForConn(conn)
	sh.mu.Lock()
	if s.closed.Load() {
		sh.mu.Unlock()
		_ = conn.Close()
		return false
	}
	sh.conns[conn] = struct{}{}
	sh.mu.Unlock()
	return true
}

// untrackConn убирает соединение из списка активных сессий.
func (s *Server) untrackConn(conn net.Conn) {
	sh := s.shardForConn(conn)
	sh.mu.Lock()
	delete(sh.conns, conn)
	sh.mu.Unlock()
}

// closeTracked закрывает соединение и убирает его из списка активных
// сессий.
func (s *Server) closeTracked(conn net.Conn) {
	s.untrackConn(conn)
	_ = conn.Close()
}

// trackBindListener регистрирует слушатель ожидающего BIND.
func (s *Server) trackBindListener(listener net.Listener) bool {
	s.bindMu.Lock()
	if s.closed.Load() {
		s.bindMu.Unlock()
		_ = listener.Close()
		return false
	}
	s.bindListeners[listener] = struct{}{}
	s.bindMu.Unlock()
	return true
}

// closeTrackedListener закрывает и удаляет слушатель BIND.
func (s *Server) closeTrackedListener(listener net.Listener) {
	s.bindMu.Lock()
	delete(s.bindListeners, listener)
	s.bindMu.Unlock()
	_ = listener.Close()
}

// handle обслуживает одно клиентское соединение.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()

	state := s.state.Load()
	cfg := state.cfg

	// Время состояния FIN-WAIT-2 задаётся для всех соединений сессии.
	applyTCPFinWait(conn, cfg)
	// Проверки живости обнаруживают мёртвых клиентов, не закрывших
	// соединение: при отключённом таймауте простоя такая сессия иначе
	// занимала бы место бесконечно.
	applyTCPKeepAlive(conn, cfg)
	remote, _ := netip.AddrFromSlice(conn.RemoteAddr().(*net.TCPAddr).IP)
	remote = remote.Unmap()
	local := tcpAddrPort(conn.LocalAddr())
	remotePort := uint16(conn.RemoteAddr().(*net.TCPAddr).Port)

	// Снимок правил используется и для оценки, и для резервирования места:
	// после перечитывания конфигурации счётчики относятся к прежним
	// правилам, и освобождать место нужно в них же.
	rules := state.rules

	// Счётчики сессии закрепляются за одним сегментом: начало и окончание
	// сессии изменяют один счётчик активных, а учёт байт не выбирает
	// сегмент заново.
	sc := s.counters.NewSessionCounter()

	// Клиентские правила решают, может ли клиент общаться с сервером.
	decision := rules.matchClient(remote, remotePort, local)
	if !decision.Allowed {
		sc.RuleBlock()
		s.logger.Warn("client blocked", "client", remote.String(), "rule", ruleDescription(decision.Rule))
		return
	}
	if !rules.acquire(decision.Rule) {
		sc.RuleBlock()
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
		s.handleV5(conn, reader, remote, remotePort, state, sc)
	case socks.Version4:
		s.handleV4(conn, reader, remote, remotePort, state, sc)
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

// acquireLimited атомарно резервирует место при положительном пределе.
func acquireLimited(active *atomic.Int64, limit int64) bool {
	if limit <= 0 {
		active.Add(1)
		return true
	}
	for {
		current := active.Load()
		if current >= limit {
			return false
		}
		if active.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

// acquireConnection резервирует handler клиентского соединения.
func (s *Server) acquireConnection() bool {
	return acquireLimited(&s.activeConnections, s.maxConnections.Load())
}

// releaseConnection освобождает handler клиентского соединения.
func (s *Server) releaseConnection() {
	s.activeConnections.Add(-1)
}

// acquireAuth ограничивает параллелизм проверок паролей без очереди ожидания.
func (s *Server) acquireAuth() bool {
	return acquireLimited(&s.activeAuth, s.maxAuth.Load())
}

// releaseAuth освобождает место проверки пароля.
func (s *Server) releaseAuth() {
	s.activeAuth.Add(-1)
}

// acquireSession резервирует место для сессии.
//
// Возвращает false, если достигнут предел числа одновременных сессий.
// Предел, равный нулю, означает отсутствие ограничения. Счётчик
// обновляется сравнением и заменой, поэтому обслуживание сессий не
// требует блокировок.
func (s *Server) acquireSession() bool {
	return acquireLimited(&s.activeSessions, s.maxSessions.Load())
}

// releaseSession возвращает место сессии.
func (s *Server) releaseSession() {
	s.activeSessions.Add(-1)
}
