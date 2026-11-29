package server

import (
	"net"
	"time"

	"hemwire/internal/config"
)

// applyTCPKeepAlive включает проверки живости клиентского соединения.
//
// Параметр timeouts.tcp_keepalive задаёт период проверок. Проверки
// обнаруживают мёртвых клиентов, не закрывших соединение: при отключённом
// таймауте простоя такая сессия иначе занимала бы место бесконечно.
// Нулевое значение оставляет настройку среды выполнения.
//
// Ошибки игнорируются: параметр необязателен, и его применение не должно
// прерывать сессию.
func applyTCPKeepAlive(conn net.Conn, cfg *config.Config) {
	period := cfg.Timeout.KeepAliveDuration()
	if period <= 0 {
		return
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(period)
}

// connectTimeout возвращает таймаут установки соединения для сессии.
//
// Правило переопределяет общий таймаут: положительное значение
// timeout_connect правила используется вместо timeouts.connect.
func connectTimeout(rule *config.Rule, cfg *config.Config) time.Duration {
	if rule != nil && rule.TimeoutConnect > 0 {
		return time.Duration(rule.TimeoutConnect) * time.Second
	}
	return cfg.Timeout.ConnectDuration()
}

// ioTimeout возвращает таймаут простоя для сессии указанного протокола.
//
// Правило переопределяет общий таймаут: положительное значение timeout_io
// правила используется вместо timeouts.io. Без правила берётся общий таймаут
// соответствующего протокола: timeouts.io_tcp или timeouts.io_udp, а при их
// отсутствии — timeouts.io.
func ioTimeout(rule *config.Rule, cfg *config.Config, udp bool) time.Duration {
	if rule != nil && rule.TimeoutIO > 0 {
		return time.Duration(rule.TimeoutIO) * time.Second
	}
	return cfg.Timeout.IODuration(udp)
}
