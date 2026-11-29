package config

import (
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// rawConfig — представление файла конфигурации в YAML.
//
// Поля повторяют структуру Config, но используют строковые значения там,
// где разбор выполняется собственными средствами пакета: адреса, порты,
// диапазоны портов и списки перечислений.
type rawConfig struct {
	// settings — настройки сервера без списков правил.
	settings rawSettings
	// ClientRules — правила доступа к серверу.
	ClientRules []rawRule `yaml:"-"`
	// SocksRules — правила доступа к запросам SOCKS.
	SocksRules []rawRule `yaml:"-"`
}

// rawSettings — настройки сервера без списков правил.
type rawSettings struct {
	// Log — параметры журналирования.
	Log rawLog `yaml:"log"`
	// Listen — адреса, на которых сервер принимает соединения.
	Listen []rawListen `yaml:"listen"`
	// External — адреса для исходящих соединений.
	External []string `yaml:"external"`
	// ExternalRotation — способ выбора внешнего адреса.
	ExternalRotation string `yaml:"external_rotation"`
	// SocksAuth — методы аутентификации для запросов SOCKS.
	SocksAuth []string `yaml:"socks_auth"`
	// PasswordFiles — файлы htpasswd с учётными данными.
	PasswordFiles []string `yaml:"password_files"`
	// GeoIPFile — файл базы GeoIP, по которой определяется страна клиента.
	GeoIPFile string `yaml:"geoip_file"`
	// Timeouts — таймауты сервера.
	Timeouts rawTimeouts `yaml:"timeouts"`
	// UDP — параметры UDP-ассоциаций.
	UDP rawUDP `yaml:"udp"`
	// User — пользователи, от имени которых работает сервер.
	User rawUser `yaml:"user"`
	// MaxSessions — предел числа одновременных сессий.
	MaxSessions int `yaml:"max_sessions"`
	// MaxConnections — предел числа обслуживаемых клиентских соединений.
	MaxConnections *int `yaml:"max_connections"`
	// MaxAuth — предел одновременных проверок учётных данных.
	MaxAuth *int `yaml:"max_auth"`
}

// rawLog — параметры журналирования в YAML.
type rawLog struct {
	// Level — минимальный уровень записываемых сообщений.
	Level string `yaml:"level"`
	// Format — формат записей в файле журнала.
	Format string `yaml:"format"`
	// File — путь к файлу журнала.
	File string `yaml:"file"`
	// Console — писать ли журнал в консоль, если задан файл.
	Console bool `yaml:"console"`
	// ConsoleFormat — формат записей в консоли.
	ConsoleFormat string `yaml:"console_format"`
	// Rotation — параметры ротации файла журнала.
	Rotation rawLogRotation `yaml:"rotation"`
}

// rawLogRotation — параметры ротации файла журнала в YAML.
type rawLogRotation struct {
	// MaxSizeMB — предел размера файла в мегабайтах.
	MaxSizeMB int `yaml:"max_size_mb"`
	// MaxBackups — сколько старых файлов хранить.
	MaxBackups int `yaml:"max_backups"`
	// MaxAgeDays — сколько дней хранить старые файлы.
	MaxAgeDays int `yaml:"max_age_days"`
	// Compress — сжимать ли старые файлы.
	Compress bool `yaml:"compress"`
}

// rawListen — адрес прослушивания в YAML.
type rawListen struct {
	// Address — IP-адрес или имя интерфейса.
	Address string `yaml:"address"`
	// Port — TCP-порт.
	Port int `yaml:"port"`
	// Protocol — ограничение семейства адресов.
	Protocol string `yaml:"protocol"`
}

// rawTimeouts — таймауты сервера в YAML.
type rawTimeouts struct {
	// Указатели отличают отсутствующее поле от явно заданного нуля.
	// Negotiate — время согласования сессии.
	Negotiate *int `yaml:"negotiate"`
	// Connect — время установки соединения с назначением.
	Connect *int `yaml:"connect"`
	// IO — время простоя установленной сессии.
	IO *int `yaml:"io"`
	// IOTCP — время простоя сессии TCP.
	IOTCP *int `yaml:"io_tcp"`
	// IOUDP — время простоя сессии UDP.
	IOUDP *int `yaml:"io_udp"`
	// TCPFinWait — время состояния FIN-WAIT-2.
	TCPFinWait *int `yaml:"tcp_fin_wait"`
	// TCPKeepAlive — период проверок живости клиентских соединений.
	TCPKeepAlive *int `yaml:"tcp_keepalive"`
}

// rawUDP — параметры UDP в YAML.
type rawUDP struct {
	// PortRange — диапазон портов для UDP-ассоциаций.
	PortRange string `yaml:"port_range"`
	// ConnectDst — подключать ли исходящий сокет к назначению.
	ConnectDst *bool `yaml:"connect_dst"`
	// MaxDestinations — предел назначений одной ассоциации.
	MaxDestinations *int `yaml:"max_destinations"`
	MaxResolved     *int `yaml:"max_resolved"`
	// MaxSockets — общий предел сокетов назначений сервера.
	MaxSockets *int `yaml:"max_sockets"`
}

// rawUser — пользователи сервера в YAML.
type rawUser struct {
	// Privileged — пользователь, на которого сервер может переключиться.
	Privileged string `yaml:"privileged"`
	// Unprivileged — пользователь, от имени которого работает сервер.
	Unprivileged string `yaml:"unprivileged"`
}

// rawRule — правило контроля доступа в YAML.
type rawRule struct {
	// Action — действие правила: pass или block.
	Action string `yaml:"action"`
	// From — адрес источника клиента.
	From string `yaml:"from"`
	// FromPort — ограничение по исходному порту.
	FromPort string `yaml:"from_port"`
	// To — адрес назначения.
	To string `yaml:"to"`
	// ToPort — ограничение по порту назначения.
	ToPort string `yaml:"to_port"`
	// Command — команды SOCKS, к которым применяется правило.
	Command []string `yaml:"command"`
	// Protocol — транспортные протоколы, к которым применяется правило.
	Protocol []string `yaml:"protocol"`
	// ProxyProtocol — версии протокола SOCKS.
	ProxyProtocol []string `yaml:"proxy_protocol"`
	// SocksAuth — методы аутентификации запросов.
	SocksAuth []string `yaml:"socks_auth"`
	// User — имена пользователей, которым разрешён доступ.
	User []string `yaml:"user"`
	// PasswordFiles — файлы htpasswd с учётными данными пользователей
	// правила.
	PasswordFiles []string `yaml:"password_files"`
	// Log — журналируемые события.
	Log []string `yaml:"log"`
	// SessionMax — предел числа одновременных сессий.
	SessionMax int `yaml:"session_max"`
	// SessionThrottle — ограничение частоты сессий: число за интервал.
	SessionThrottle int `yaml:"session_throttle"`
	// SessionThrottleInterval — длина интервала ограничения в секундах.
	SessionThrottleInterval int `yaml:"session_throttle_interval"`
	// TimeoutConnect — таймаут установки соединения для правила.
	TimeoutConnect int `yaml:"timeout_connect"`
	// TimeoutIO — таймаут простоя для правила.
	TimeoutIO int `yaml:"timeout_io"`
	// UDPPortRange — диапазон UDP-портов для правила.
	UDPPortRange string `yaml:"udp_port_range"`
	// Line — номер строки правила в файле.
	Line int `yaml:"-"`
}

// Parse читает файл конфигурации и возвращает скомпилированную
// конфигурацию.
func Parse(path string) (*Config, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	cfg, err := ParseReader(fh, path)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParseReader читает конфигурацию из r.
//
// Неизвестные ключи отклоняются, чтобы опечатка в имени параметра не
// осталась незамеченной.
func ParseReader(r io.Reader, path string) (*Config, error) {
	var node yaml.Node
	decoder := yaml.NewDecoder(r)
	if err := decoder.Decode(&node); err != nil {
		if err == io.EOF {
			// Пустой файл — используются значения по умолчанию.
			node = yaml.Node{}
		} else {
			return nil, err
		}
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("configuration must contain only one YAML document")
	}
	raw, err := decodeRaw(&node)
	if err != nil {
		return nil, err
	}

	cfg, err := raw.compile(path)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// decodeRaw разбирает документ в представление файла конфигурации.
//
// Правила разбираются отдельно, чтобы записать в каждое из них номер
// строки: сообщения об ошибках должны указывать на конкретное место файла.
func decodeRaw(node *yaml.Node) (*rawConfig, error) {
	raw := &rawConfig{}
	doc := documentRoot(node)
	if doc == nil || len(doc.Content) == 0 {
		return raw, nil
	}
	if err := checkKnownKeys(doc, configKeys, ""); err != nil {
		return nil, err
	}
	if err := checkNestedKeys(doc); err != nil {
		return nil, err
	}
	// Списки правил разбираются отдельно: при разборе всего документа
	// номера строк в правилах не проставляются. Поэтому общий разбор
	// выполняется без них.
	if err := doc.Decode(&raw.settings); err != nil {
		return nil, err
	}

	if err := decodeRules(node, "client_rules", &raw.ClientRules); err != nil {
		return nil, err
	}
	if err := decodeRules(node, "socks_rules", &raw.SocksRules); err != nil {
		return nil, err
	}
	return raw, nil
}

// documentRoot возвращает корневое отображение документа.
//
// Декодирование в узел даёт документ, содержимое которого состоит из
// единственного отображения.
func documentRoot(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return nil
		}
		return node.Content[0]
	}
	return node
}

// configKeys — допустимые ключи верхнего уровня файла конфигурации.
var configKeys = map[string]bool{
	"log":               true,
	"listen":            true,
	"external":          true,
	"external_rotation": true,
	"socks_auth":        true,
	"password_files":    true,
	"geoip_file":        true,
	"timeouts":          true,
	"udp":               true,
	"user":              true,
	"max_sessions":      true,
	"max_connections":   true,
	"max_auth":          true,
	"client_rules":      true,
	"socks_rules":       true,
}

// logKeys — допустимые ключи параметров журналирования.
var logKeys = map[string]bool{
	"level":          true,
	"format":         true,
	"file":           true,
	"console":        true,
	"console_format": true,
	"rotation":       true,
}

// logRotationKeys — допустимые ключи параметров ротации.
var logRotationKeys = map[string]bool{
	"max_size_mb":  true,
	"max_backups":  true,
	"max_age_days": true,
	"compress":     true,
}

// listenKeys — допустимые ключи адреса прослушивания.
var listenKeys = map[string]bool{
	"address":  true,
	"port":     true,
	"protocol": true,
}

// timeoutKeys — допустимые ключи таймаутов.
var timeoutKeys = map[string]bool{
	"negotiate":     true,
	"connect":       true,
	"io":            true,
	"io_tcp":        true,
	"io_udp":        true,
	"tcp_fin_wait":  true,
	"tcp_keepalive": true,
}

// udpKeys — допустимые ключи параметров UDP.
var udpKeys = map[string]bool{
	"port_range":       true,
	"connect_dst":      true,
	"max_destinations": true,
	"max_resolved":     true,
	"max_sockets":      true,
}

// userKeys — допустимые ключи пользователей.
var userKeys = map[string]bool{
	"privileged":   true,
	"unprivileged": true,
}

// ruleKeys — допустимые ключи правила.
var ruleKeys = map[string]bool{
	"action":                    true,
	"from":                      true,
	"from_port":                 true,
	"to":                        true,
	"to_port":                   true,
	"command":                   true,
	"protocol":                  true,
	"proxy_protocol":            true,
	"socks_auth":                true,
	"user":                      true,
	"password_files":            true,
	"log":                       true,
	"session_max":               true,
	"session_throttle":          true,
	"session_throttle_interval": true,
	"timeout_connect":           true,
	"timeout_io":                true,
	"udp_port_range":            true,
}

// checkNestedKeys проверяет ключи вложенных секций конфигурации.
//
// Проверяются секции таймаутов, параметров UDP, пользователей и адресов
// прослушивания.
func checkNestedKeys(doc *yaml.Node) error {
	if value := findKey(doc, "log"); value != nil {
		if err := checkKnownKeys(value, logKeys, "log"); err != nil {
			return err
		}
		if rotation := findKey(value, "rotation"); rotation != nil {
			if err := checkKnownKeys(rotation, logRotationKeys, "log.rotation"); err != nil {
				return err
			}
		}
	}
	if value := findKey(doc, "timeouts"); value != nil {
		if err := checkKnownKeys(value, timeoutKeys, "timeouts"); err != nil {
			return err
		}
	}
	if value := findKey(doc, "udp"); value != nil {
		if err := checkKnownKeys(value, udpKeys, "udp"); err != nil {
			return err
		}
	}
	if value := findKey(doc, "user"); value != nil {
		if err := checkKnownKeys(value, userKeys, "user"); err != nil {
			return err
		}
	}
	if value := findKey(doc, "listen"); value != nil {
		if value.Kind != yaml.SequenceNode {
			return fmt.Errorf("line %d: listen: expected a list", value.Line)
		}
		for _, item := range value.Content {
			if err := checkKnownKeys(item, listenKeys, "listen"); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkKnownKeys проверяет, что в отображении нет неизвестных ключей.
//
// Проверка выполняется вручную, потому что строгий режим разбора YAML
// теряется при декодировании через узел документа.
func checkKnownKeys(node *yaml.Node, known map[string]bool, prefix string) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if !known[key.Value] {
			name := key.Value
			if prefix != "" {
				name = prefix + "." + name
			}
			return fmt.Errorf("line %d: unknown parameter %q", key.Line, name)
		}
	}
	return nil
}

// decodeRules разбирает список правил и проставляет номера строк.
func decodeRules(doc *yaml.Node, key string, out *[]rawRule) error {
	value := findKey(documentRoot(doc), key)
	if value == nil {
		return nil
	}
	if value.Kind != yaml.SequenceNode {
		return fmt.Errorf("line %d: %s: expected a list", value.Line, key)
	}
	for _, item := range value.Content {
		if err := checkKnownKeys(item, ruleKeys, key); err != nil {
			return err
		}
		var rule rawRule
		if err := item.Decode(&rule); err != nil {
			return err
		}
		rule.Line = item.Line
		*out = append(*out, rule)
	}

	return nil
}

// findKey находит значение ключа в документе.
func findKey(doc *yaml.Node, key string) *yaml.Node {
	if doc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == key {
			return doc.Content[i+1]
		}
	}
	return nil
}
