package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Command — команда протокола SOCKS, которой может соответствовать правило.
type Command int

const (
	// CmdConnect — команда CONNECT.
	CmdConnect Command = iota
	// CmdBind — команда BIND.
	CmdBind
	// CmdBindReply — ответ на запрос BIND.
	CmdBindReply
	// CmdUDPAssociate — команда UDP ASSOCIATE.
	CmdUDPAssociate
	// CmdUDPReply — ответ на запрос UDP.
	CmdUDPReply
)

// commandNames сопоставляет написание команды в конфигурации её значению.
var commandNames = map[string]Command{
	"connect":      CmdConnect,
	"bind":         CmdBind,
	"bindreply":    CmdBindReply,
	"udpassociate": CmdUDPAssociate,
	"udpreply":     CmdUDPReply,
}

// String возвращает написание команды в конфигурации.
func (c Command) String() string {
	for name, cmd := range commandNames {
		if cmd == c {
			return name
		}
	}
	return "unknown"
}

// Protocol — транспортный протокол, которому может соответствовать правило.
type Protocol int

const (
	// ProtoTCP — протокол TCP.
	ProtoTCP Protocol = iota
	// ProtoUDP — протокол UDP.
	ProtoUDP
)

// ProxyProtocol — версия протокола SOCKS, которой может соответствовать
// правило.
type ProxyProtocol int

const (
	// SocksV4 — соответствует SOCKS4 и SOCKS4a.
	SocksV4 ProxyProtocol = iota
	// SocksV5 — соответствует SOCKS5.
	SocksV5
)

// RuleType различает клиентские правила и правила socks.
type RuleType int

const (
	// ClientRule — правило, решающее, может ли клиент вообще общаться с
	// сервером.
	ClientRule RuleType = iota
	// SocksRule — правило, решающее, разрешён ли запрос SOCKS.
	SocksRule
)

// Action — результат применения подходящего правила.
type Action int

const (
	// Pass разрешает запрос.
	Pass Action = iota
	// Block запрещает запрос.
	Block
)

// String возвращает написание действия в конфигурации.
func (a Action) String() string {
	if a == Pass {
		return "pass"
	}
	return "block"
}

// LogEvent определяет события, которые правило хочет журналировать.
type LogEvent int

const (
	// LogConnect — журналирует установление сессии.
	LogConnect LogEvent = iota
	// LogDisconnect — журналирует завершение сессии.
	LogDisconnect
	// LogError — журналирует ошибки, возникшие во время сессии.
	LogError
	// LogIOop — журналирует операции ввода-вывода низкого уровня.
	LogIOop
	// LogTCPInfo — журналирует сведения уровня TCP.
	LogTCPInfo
)

// Rule — одно правило контроля доступа.
//
// Исход решает первое подошедшее правило.
type Rule struct {
	// Type — вид правила.
	Type RuleType
	// Action — действие при подошедшем правиле.
	Action Action
	// From — адрес источника клиента.
	From Address
	// To — адрес назначения: в клиентских правилах — адрес, на котором
	// сервер принимает соединение, в правилах socks — назначение запроса.
	To Address
	// FromPort ограничивает исходный порт.
	FromPort PortSpec
	// ToPort ограничивает порт назначения.
	ToPort PortSpec
	// Commands ограничивает правило заданными командами SOCKS.
	Commands []Command
	// Protocols ограничивает правило заданными транспортными протоколами.
	Protocols []Protocol
	// ProxyProtocols ограничивает правило заданными версиями SOCKS.
	ProxyProtocols []ProxyProtocol
	// SocksAuth ограничивает правило заданными методами аутентификации.
	SocksAuth []string
	// Users ограничивает правило заданными именами пользователей.
	Users []string
	// PasswordFiles — файлы htpasswd, по которым проверяется пароль
	// пользователя этого правила.
	PasswordFiles []string
	// LogEvents определяет журналируемые события для подошедших сессий.
	LogEvents []LogEvent
	// MaxSessions ограничивает число одновременных сессий.
	MaxSessions int
	// Throttle ограничивает число сессий за интервал.
	Throttle int
	// ThrottleInterval — длина интервала ограничения в секундах.
	ThrottleInterval int
	// TimeoutConnect переопределяет общий таймаут установки соединения.
	TimeoutConnect int
	// TimeoutIO переопределяет общий таймаут ввода-вывода.
	TimeoutIO int
	// UDPPortLow и UDPPortHigh задают диапазон UDP-портов для серверной
	// стороны UDP-ассоциации.
	UDPPortLow  uint16
	UDPPortHigh uint16
	// Line — номер строки правила в файле конфигурации.
	Line int
}

// MatchesCommand сообщает, применяется ли правило к заданной команде.
func (r *Rule) MatchesCommand(cmd Command) bool {
	if len(r.Commands) == 0 {
		return true
	}
	for _, c := range r.Commands {
		if c == cmd {
			return true
		}
	}
	return false
}

// MatchesProtocol сообщает, применяется ли правило к заданному протоколу.
func (r *Rule) MatchesProtocol(proto Protocol) bool {
	if len(r.Protocols) == 0 {
		return true
	}
	for _, p := range r.Protocols {
		if p == proto {
			return true
		}
	}
	return false
}

// MatchesProxyProtocol сообщает, применяется ли правило к заданной версии.
func (r *Rule) MatchesProxyProtocol(proto ProxyProtocol) bool {
	if len(r.ProxyProtocols) == 0 {
		return true
	}
	for _, p := range r.ProxyProtocols {
		if p == proto {
			return true
		}
	}
	return false
}

// MatchesMethod сообщает, разрешает ли правило заданный метод
// аутентификации.
func (r *Rule) MatchesMethod(method string) bool {
	if len(r.SocksAuth) == 0 {
		return true
	}
	for _, m := range r.SocksAuth {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// MatchesUser сообщает, разрешает ли правило заданного пользователя.
//
// Пустое имя пользователя соответствует правилу, не ограничивающему
// пользователей.
func (r *Rule) MatchesUser(user string) bool {
	if len(r.Users) == 0 {
		return true
	}
	for _, u := range r.Users {
		if u == user {
			return true
		}
	}
	return false
}

// WantsLog сообщает, следует ли журналировать заданное событие.
func (r *Rule) WantsLog(event LogEvent) bool {
	for _, e := range r.LogEvents {
		if e == event {
			return true
		}
	}
	return false
}

// String возвращает краткое описание правила.
func (r *Rule) String() string {
	var b strings.Builder
	if r.Type == ClientRule {
		b.WriteString("client ")
	}
	b.WriteString(r.Action.String())
	b.WriteString(" { from: ")
	b.WriteString(r.From.String())
	b.WriteString(" to: ")
	b.WriteString(r.To.String())
	b.WriteString(" }")
	return b.String()
}

// parseCommandList разбирает список названий команд.
func parseCommandList(value string) ([]Command, error) {
	var out []Command
	for _, field := range strings.Fields(value) {
		cmd, ok := commandNames[strings.ToLower(field)]
		if !ok {
			return nil, fmt.Errorf("unknown command %q", field)
		}
		out = append(out, cmd)
	}
	return out, nil
}

// parseProtocolList разбирает список названий протоколов.
func parseProtocolList(value string) ([]Protocol, error) {
	var out []Protocol
	for _, field := range strings.Fields(value) {
		switch strings.ToLower(field) {
		case "tcp":
			out = append(out, ProtoTCP)
		case "udp":
			out = append(out, ProtoUDP)
		default:
			return nil, fmt.Errorf("unknown protocol %q", field)
		}
	}
	return out, nil
}

// parseProxyProtocolList разбирает список версий протокола SOCKS.
func parseProxyProtocolList(value string) ([]ProxyProtocol, error) {
	var out []ProxyProtocol
	for _, field := range strings.Fields(value) {
		switch strings.ToLower(field) {
		case "socks_v4", "socks4":
			out = append(out, SocksV4)
		case "socks_v5", "socks5":
			out = append(out, SocksV5)
		default:
			return nil, fmt.Errorf("unknown proxy protocol %q", field)
		}
	}
	return out, nil
}

// addressOf возвращает адрес клиентского соединения.
func addressOf(addr netip.Addr) Address {
	return Address{Kind: KindIP, Addr: addr, Text: addr.String()}
}
