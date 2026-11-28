package server

import (
	"time"

	"hemwire/internal/config"
)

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
