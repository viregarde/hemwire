// Пакет stats реализует счётчики сервера.
//
// Счётчики разбиты на сегменты по числу доступных процессоров, чтобы
// одновременные сессии не работали с одной и той же строкой кэша. В
// каждом сегменте счётчики хранятся в отдельных атомарных переменных,
// благодаря чему обновление счётчика выполняется одной атомарной
// операцией.
package stats

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
)

// shard хранит счётчики одного процессора.
type shard struct {
	// sessions — количество установленных сессий.
	sessions atomic.Uint64
	// sessionErrors — количество неудачных сессий.
	sessionErrors atomic.Uint64
	// bytesIn — количество байт, полученных от клиентов.
	bytesIn atomic.Uint64
	// bytesOut — количество байт, отправленных клиентам.
	bytesOut atomic.Uint64
	// connections — количество принятых соединений.
	connections atomic.Uint64
	// active — количество активных в данный момент сессий.
	active atomic.Int64
	// authFailures — количество неудачных попыток аутентификации.
	authFailures atomic.Uint64
	// ruleBlocks — количество запросов, заблокированных правилами.
	ruleBlocks atomic.Uint64
	// udpPackets — количество перенаправленных пакетов UDP.
	udpPackets atomic.Uint64
	// Разделитель уменьшает false sharing соседних сегментов на типичной
	// 64-байтной строке кэша.
	_ [56]byte
}

// Counters — снимок значений счётчиков сервера.
type Counters struct {
	// Sessions — количество установленных сессий.
	Sessions uint64
	// SessionErrors — количество неудачных сессий.
	SessionErrors uint64
	// BytesIn — количество байт, полученных от клиентов.
	BytesIn uint64
	// BytesOut — количество байт, отправленных клиентам.
	BytesOut uint64
	// Connections — количество принятых соединений.
	Connections uint64
	// Active — количество активных в данный момент сессий.
	Active int64
	// AuthFailures — количество неудачных попыток аутентификации.
	AuthFailures uint64
	// RuleBlocks — количество запросов, заблокированных правилами.
	RuleBlocks uint64
	// UDPPackets — количество перенаправленных пакетов UDP.
	UDPPackets uint64
	// Since — время запуска сервера.
	Since time.Time
}

// Stats собирает счётчики сервера.
type Stats struct {
	shards []shard
	// mask выбирает сегмент для счётчика.
	mask uint64
	// since — время запуска сервера.
	since time.Time
	// nextCPU — счётчик для выдачи сегментов по кругу.
	nextCPU atomic.Uint64
}

// New создаёт новый набор счётчиков.
func New() *Stats {
	n := runtime.GOMAXPROCS(0)
	if n < 1 {
		n = 1
	}
	// Округляем число сегментов до степени двойки, чтобы сегмент можно
	// было выбирать маской.
	size := 1
	for size < n {
		size *= 2
	}
	return &Stats{
		shards: make([]shard, size),
		mask:   uint64(size - 1),
		since:  time.Now(),
	}
}

// shardFor возвращает сегмент, к которому относится счётчик.
//
// Сегменты выдаются по кругу, благодаря чему обновления разных сессий
// распределяются по всем сегментам.
func (s *Stats) shardFor() *shard {
	seq := s.nextCPU.Add(1)
	return &s.shards[seq&s.mask]
}

// UDPCounter — счётчик, закреплённый за одной UDP-ассоциацией.
// Закрепление убирает глобальный выбор сегмента из пути каждого пакета.
type UDPCounter struct {
	shard *shard
}

// NewUDPCounter выделяет UDP-ассоциации постоянный сегмент счётчиков.
func (s *Stats) NewUDPCounter() *UDPCounter {
	return &UDPCounter{shard: s.shardFor()}
}

// UDPPacket учитывает перенаправленный пакет своей ассоциации.
func (c *UDPCounter) UDPPacket() {
	c.shard.udpPackets.Add(1)
}

// RuleBlock учитывает отклонённый пакет в закреплённом сегменте.
func (c *UDPCounter) RuleBlock() {
	c.shard.ruleBlocks.Add(1)
}

// Session учитывает установление сессии.
func (s *Stats) Session() {
	s.shardFor().sessions.Add(1)
}

// SessionError учитывает неудачную сессию.
func (s *Stats) SessionError() {
	s.shardFor().sessionErrors.Add(1)
}

// Connection учитывает принятое соединение.
func (s *Stats) Connection() {
	s.shardFor().connections.Add(1)
}

// AuthFailure учитывает неудачную попытку аутентификации.
func (s *Stats) AuthFailure() {
	s.shardFor().authFailures.Add(1)
}

// RuleBlock учитывает запрос, заблокированный правилом.
func (s *Stats) RuleBlock() {
	s.shardFor().ruleBlocks.Add(1)
}

// UDPPacket учитывает перенаправленный пакет UDP.
func (s *Stats) UDPPacket() {
	s.shardFor().udpPackets.Add(1)
}

// AddIn учитывает байты, полученные от клиентов.
func (s *Stats) AddIn(n int64) {
	if n > 0 {
		s.shardFor().bytesIn.Add(uint64(n))
	}
}

// AddOut учитывает байты, отправленные клиентам.
func (s *Stats) AddOut(n int64) {
	if n > 0 {
		s.shardFor().bytesOut.Add(uint64(n))
	}
}

// SessionStart учитывает начало сессии.
func (s *Stats) SessionStart() {
	s.shardFor().active.Add(1)
}

// SessionEnd учитывает окончание сессии.
func (s *Stats) SessionEnd() {
	s.shardFor().active.Add(-1)
}

// Snapshot возвращает снимок значений счётчиков.
func (s *Stats) Snapshot() Counters {
	var c Counters
	for i := range s.shards {
		sh := &s.shards[i]
		c.Sessions += sh.sessions.Load()
		c.SessionErrors += sh.sessionErrors.Load()
		c.BytesIn += sh.bytesIn.Load()
		c.BytesOut += sh.bytesOut.Load()
		c.Connections += sh.connections.Load()
		c.Active += sh.active.Load()
		c.AuthFailures += sh.authFailures.Load()
		c.RuleBlocks += sh.ruleBlocks.Load()
		c.UDPPackets += sh.udpPackets.Load()
	}
	c.Since = s.since
	return c
}

// String возвращает читаемое человеком сводное состояние счётчиков.
func (c Counters) String() string {
	return fmt.Sprintf(
		"uptime=%s sessions=%d errors=%d active=%d connections=%d "+
			"bytes_in=%d bytes_out=%d auth_failures=%d rule_blocks=%d udp_packets=%d",
		time.Since(c.Since).Truncate(time.Second),
		c.Sessions, c.SessionErrors, c.Active, c.Connections,
		c.BytesIn, c.BytesOut, c.AuthFailures, c.RuleBlocks, c.UDPPackets)
}
