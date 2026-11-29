// Пакет config реализует файл конфигурации hemwire.
//
// Файл конфигурации задаёт настройки сервера и правила контроля доступа.
// Поддерживаемый набор директив описан в README.
package config

import (
	"fmt"
	"net/netip"
	"runtime"
	"time"
)

// LogFormat — формат вывода журнала.
type LogFormat string

const (
	// LogFormatText — текстовый формат, удобный для чтения человеком.
	LogFormatText LogFormat = "text"
	// LogFormatJSON — формат JSON, пригодный для машинной обработки.
	LogFormatJSON LogFormat = "json"
)

// LogRotation задаёт параметры ротации файла журнала по размеру.
type LogRotation struct {
	// MaxSizeMB — предел размера файла в мегабайтах. При превышении
	// предела файл ротируется.
	MaxSizeMB int
	// MaxBackups — сколько старых файлов хранить. Ноль означает, что
	// хранятся все.
	MaxBackups int
	// MaxAgeDays — сколько дней хранить старые файлы. Ноль означает, что
	// срок хранения не ограничен.
	MaxAgeDays int
	// Compress — сжимать ли старые файлы.
	Compress bool
}

// LogConfig описывает журналирование работы сервера.
type LogConfig struct {
	// Level — минимальный уровень записываемых сообщений.
	Level string
	// Format — формат записей в файле журнала.
	Format string
	// File — путь к файлу журнала. Пустое значение означает, что журнал
	// пишется только в консоль.
	File string
	// Console — писать ли журнал в консоль, если задан файл.
	Console bool
	// ConsoleFormat — формат записей в консоли.
	ConsoleFormat string
	// Rotation — параметры ротации файла журнала.
	Rotation LogRotation
}

// ListenAddress — адрес, на котором сервер принимает соединения.
type ListenAddress struct {
	// Address — IP-адрес для прослушивания. Он пуст, когда сервер
	// слушает все адреса интерфейса.
	Address string
	// Interface — имя интерфейса для прослушивания.
	Interface string
	// Port — TCP-порт для прослушивания.
	Port int
	// Protocol — ограничение семейства адресов.
	Protocol string
}

// String возвращает краткое описание адреса прослушивания.
func (l ListenAddress) String() string {
	if l.Interface != "" {
		return fmt.Sprintf("%s port %d", l.Interface, l.Port)
	}
	return fmt.Sprintf("%s port %d", l.Address, l.Port)
}

// Timeout хранит настраиваемые таймауты сервера.
type Timeout struct {
	// Negotiate — число секунд, отведённое клиенту на согласование
	// сессии.
	Negotiate int
	// Connect — число секунд, отведённое на установку соединения.
	Connect int
	// IO — число секунд, в течение которых установленная сессия может
	// простаивать.
	IO int
	// IOTCP — таймаут простоя для сессий TCP.
	IOTCP int
	// IOUDP — таймаут простоя для сессий UDP.
	IOUDP int
	// Явный ноль в YAML отличается от наследования общего таймаута IO.
	ioTCPSet, ioUDPSet bool
	// TCPFinWait — таймаут состояния FIN-WAIT-2.
	TCPFinWait int
	// TCPKeepAlive — период проверок живости клиентских соединений в
	// секундах. Ноль отключает проверки. Проверки обнаруживают мёртвых
	// клиентов, не закрывших соединение, при отключённом таймауте простоя.
	TCPKeepAlive int
}

// KeepAliveDuration возвращает период проверок живости в виде длительности.
func (t Timeout) KeepAliveDuration() time.Duration {
	return secondsToDuration(t.TCPKeepAlive)
}

// NegotiateDuration возвращает таймаут согласования в виде длительности.
func (t Timeout) NegotiateDuration() time.Duration {
	return secondsToDuration(t.Negotiate)
}

// ConnectDuration возвращает таймаут установления соединения в виде
// длительности.
func (t Timeout) ConnectDuration() time.Duration {
	return secondsToDuration(t.Connect)
}

// IODuration возвращает таймаут простоя для указанного протокола в виде
// длительности.
func (t Timeout) IODuration(udp bool) time.Duration {
	if udp {
		if t.ioUDPSet || t.IOUDP > 0 {
			return secondsToDuration(t.IOUDP)
		}
	} else if t.ioTCPSet || t.IOTCP > 0 {
		return secondsToDuration(t.IOTCP)
	}
	return secondsToDuration(t.IO)
}

// secondsToDuration переводит число секунд в длительность. Нулевое
// значение означает «без таймаута».
func secondsToDuration(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// Config — скомпилированная конфигурация сервера.
//
// После создания Config неизменяем, что позволяет передавать его рабочим
// горутинам без всяких блокировок.
type Config struct {
	// Path — файл, из которого прочитана конфигурация.
	Path string
	// Log — параметры журналирования.
	Log LogConfig
	// Listen — список адресов, на которых сервер принимает соединения.
	Listen []ListenAddress
	// External — список адресов для исходящих соединений.
	External []string
	// ExternalAddrs — разобранные адреса External в порядке конфигурации.
	// Заполняется при проверке конфигурации, чтобы исходящие соединения
	// не разбирали строки заново.
	ExternalAddrs []netip.Addr
	// ExternalRotation — способ выбора внешнего адреса.
	ExternalRotation string
	// SocksAuth — методы аутентификации, предлагаемые для запросов
	// SOCKS, в порядке предпочтения.
	SocksAuth []string
	// PasswordFiles — файлы htpasswd, по которым проверяются пароли.
	PasswordFiles []string
	// GeoIPFile — файл базы GeoIP, по которой определяется страна
	// клиента.
	GeoIPFile string
	// Geo — загруженная база GeoIP. Она не заполняется при разборе
	// конфигурации, а подгружается отдельно.
	Geo *GeoIP
	// Timeout — таймауты сервера.
	Timeout Timeout
	// UDPPortLow и UDPPortHigh задают диапазон портов для серверной
	// стороны UDP-ассоциаций.
	UDPPortLow  uint16
	UDPPortHigh uint16
	// UDPConnectDst включает соединение исходящего UDP-сокета с
	// назначением.
	UDPConnectDst bool
	// UDPMaxDestinations ограничивает число назначений одной ассоциации.
	UDPMaxDestinations int
	// UDPMaxResolved ограничивает число закреплённых пар домен/порт на ассоциацию.
	UDPMaxResolved int
	// UDPMaxSockets ограничивает общее число сокетов назначений сервера.
	UDPMaxSockets int
	// ReuseAddr включает SO_REUSEADDR на прослушивающих сокетах.
	ReuseAddr bool
	// SamePort заставляет сервер использовать тот же исходный порт, что и
	// клиент.
	SamePort bool
	// UserPrivileged — пользователь, на которого сервер может переключиться.
	UserPrivileged string
	// UserUnprivileged — пользователь, от имени которого работает сервер.
	UserUnprivileged string
	// ClientRules — правила, определяющие, может ли клиент подключиться.
	ClientRules []*Rule
	// SocksRules — правила, определяющие, разрешён ли запрос.
	SocksRules []*Rule
	// MaxSessions ограничивает общее число одновременных сессий.
	MaxSessions int
	// MaxConnections ограничивает число обслуживаемых клиентских соединений,
	// включая ещё не завершившие согласование.
	MaxConnections int
	// MaxAuth ограничивает число одновременных проверок учётных данных.
	MaxAuth int
	// Warnings — предупреждения, собранные при разборе конфигурации.
	Warnings []string
}

// Default возвращает конфигурацию со встроенными значениями по умолчанию.
func Default() *Config {
	return &Config{
		Path: "",
		Log: LogConfig{
			Level:         "info",
			Format:        "json",
			ConsoleFormat: "text",
		},
		Listen:           nil,
		ExternalRotation: "none",
		SocksAuth:        []string{"none"},
		Timeout: Timeout{
			Negotiate:    30,
			Connect:      30,
			IO:           0,
			IOTCP:        0,
			IOUDP:        86400,
			TCPKeepAlive: 60,
		},
		UDPPortLow:         0,
		UDPPortHigh:        0,
		UDPConnectDst:      true,
		UDPMaxDestinations: 256,
		UDPMaxResolved:     256,
		UDPMaxSockets:      4096,
		MaxConnections:     32768,
		MaxAuth:            runtime.GOMAXPROCS(0),
		UserUnprivileged:   "",
	}
}
