package server

import (
	"net/netip"
	"sync"

	"hemwire/internal/config"
)

// decision — результат применения правил.
type decision struct {
	// Allowed сообщает, разрешён ли запрос.
	Allowed bool
	// Rule — правило, определившее исход.
	Rule *config.Rule
	// SessionLimit — максимальное число одновременных сессий правила или
	// ноль, если правило их не ограничивает.
	SessionLimit int
	// Throttle ограничивает число сессий за интервал.
	Throttle int
	// ThrottleInterval — длина интервала ограничения.
	ThrottleInterval int
}

// ruleSet хранит правила сервера.
//
// Сами правила неизменяемы, но счётчики, реализующие ограничения сессий и
// ограничение частоты, обновляются во время работы.
type ruleSet struct {
	clientRules []*config.Rule
	socksRules  []*config.Rule
	// geo — база GeoIP, по которой определяется страна клиента.
	geo *config.GeoIP

	mu sync.Mutex
	// sessions считает активные сессии по правилам.
	sessions map[*config.Rule]int
	// throttle отслеживает число сессий по правилам и интервалам.
	throttle map[*config.Rule]*throttleState
}

// throttleState хранит состояние ограничения частоты одного правила.
type throttleState struct {
	// count — число сессий в текущем интервале.
	count int
	// reset — время окончания текущего интервала.
	reset int64
}

// newRuleSet создаёт набор правил конфигурации.
func newRuleSet(cfg *config.Config) *ruleSet {
	return &ruleSet{
		clientRules: cfg.ClientRules,
		socksRules:  cfg.SocksRules,
		geo:         cfg.Geo,
		sessions:    make(map[*config.Rule]int),
		throttle:    make(map[*config.Rule]*throttleState),
	}
}

// matchClient оценивает клиентские правила для соединения.
//
// Исход определяет первое подошедшее правило. Если ни одно правило не
// подошло, соединение блокируется.
func (rs *ruleSet) matchClient(src netip.Addr, srcPort uint16, dst netip.Addr) decision {
	for _, rule := range rs.clientRules {
		if !rule.From.MatchGeo(src, "", rs.geo) {
			continue
		}
		if !rule.FromPort.Match(srcPort) {
			continue
		}
		if !rule.To.MatchGeo(dst, "", rs.geo) {
			continue
		}
		return decision{
			Allowed:          rule.Action == config.Pass,
			Rule:             rule,
			SessionLimit:     rule.MaxSessions,
			Throttle:         rule.Throttle,
			ThrottleInterval: rule.ThrottleInterval,
		}
	}
	return decision{Allowed: false}
}

// requestInfo описывает запрос SOCKS с точки зрения правил.
type requestInfo struct {
	// Src — адрес клиента.
	Src netip.Addr
	// SrcPort — порт клиента.
	SrcPort uint16
	// Dst — адрес назначения запроса.
	Dst netip.Addr
	// DstPort — порт назначения запроса.
	DstPort uint16
	// Host — имя узла назначения, если запрос содержал его.
	Host string
	// Command — команда запроса.
	Command config.Command
	// Protocol — транспортный протокол запроса.
	Protocol config.Protocol
	// ProxyProtocol — версия протокола SOCKS.
	ProxyProtocol config.ProxyProtocol
	// Method — использованный метод аутентификации.
	Method string
	// User — аутентифицированный пользователь, если он есть.
	User string
}

// matchSocks оценивает правила socks для запроса.
//
// Исход определяет первое подошедшее правило. Если ни одно правило не
// подошло, запрос блокируется.
func (rs *ruleSet) matchSocks(info requestInfo) decision {
	for _, rule := range rs.socksRules {
		if !rs.ruleMatches(rule, info) {
			continue
		}
		return decision{
			Allowed:          rule.Action == config.Pass,
			Rule:             rule,
			SessionLimit:     rule.MaxSessions,
			Throttle:         rule.Throttle,
			ThrottleInterval: rule.ThrottleInterval,
		}
	}
	return decision{Allowed: false}
}

// ruleMatches сообщает, подходит ли правило под запрос.
//
// Проверяются все условия правила: источник, назначение, порты, команда,
// протоколы, метод аутентификации и пользователь.
func (rs *ruleSet) ruleMatches(rule *config.Rule, info requestInfo) bool {
	if !rule.From.MatchGeo(info.Src, "", rs.geo) {
		return false
	}
	if !rule.FromPort.Match(info.SrcPort) {
		return false
	}
	if !rule.To.MatchGeo(info.Dst, info.Host, rs.geo) {
		return false
	}
	if !rule.ToPort.Match(info.DstPort) {
		return false
	}
	if !rule.MatchesCommand(info.Command) {
		return false
	}
	if !rule.MatchesProtocol(info.Protocol) {
		return false
	}
	if !rule.MatchesProxyProtocol(info.ProxyProtocol) {
		return false
	}
	if !rule.MatchesMethod(info.Method) {
		return false
	}
	if !rule.MatchesUser(info.User) {
		return false
	}
	return true
}

// matchSocksAddress оценивает правила socks для запроса с известным адресом
// назначения.
//
// Запрос с именем узла проверяется для каждого разрешённого адреса:
// правило, ограничивающее адрес или сеть, должно действовать на тот адрес,
// с которым сервер действительно устанавливает соединение.
//
// Имя узла передаётся в правила одновременно с адресом, поэтому
// доменные правила сохраняют приоритет: первое совпадение определяет
// исход, и более раннее разрешающее доменное правило намеренно имеет
// приоритет над последующим запретом по адресу.
func (rs *ruleSet) matchSocksAddress(info requestInfo, addr netip.Addr) decision {
	info.Dst = addr.Unmap()
	return rs.matchSocks(info)
}

// acquire резервирует место для сессии по правилу.
//
// Функция возвращает false, если достигнут предел сессий правила или если
// ограничение частоты правила отклоняет сессию.
func (rs *ruleSet) acquire(rule *config.Rule) bool {
	if rule == nil || (rule.MaxSessions <= 0 && (rule.Throttle <= 0 || rule.ThrottleInterval <= 0)) {
		return true
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()

	if rule.MaxSessions > 0 {
		if rs.sessions[rule] >= rule.MaxSessions {
			return false
		}
	}
	if rule.Throttle > 0 && rule.ThrottleInterval > 0 {
		state := rs.throttle[rule]
		now := nowSeconds()
		if state == nil || now >= state.reset {
			state = &throttleState{count: 0, reset: now + int64(rule.ThrottleInterval)}
			rs.throttle[rule] = state
		}
		if state.count >= rule.Throttle {
			return false
		}
		state.count++
	}
	if rule.MaxSessions > 0 {
		rs.sessions[rule]++
	}
	return true
}

// release возвращает место сессии по правилу.
func (rs *ruleSet) release(rule *config.Rule) {
	if rule == nil || rule.MaxSessions <= 0 {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.sessions[rule] > 0 {
		rs.sessions[rule]--
	}
}
