package server

import (
	"net/netip"
	"reflect"
	"sync"

	"hemwire/internal/config"
)

// decision — результат применения правил.
type decision struct {
	// address — адрес, разрешённый selectAddress.
	address netip.Addr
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

	// Для неизменённых правил соседние поколения используют один бюджет.
	budgets map[*config.Rule]*ruleBudget
}

type ruleBudget struct {
	mu       sync.Mutex
	sessions int
	throttle throttleState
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
	return nextRuleSet(cfg, nil)
}

func nextRuleSet(cfg *config.Config, previous *ruleSet) *ruleSet {
	rs := &ruleSet{clientRules: cfg.ClientRules, socksRules: cfg.SocksRules, geo: cfg.Geo,
		budgets: make(map[*config.Rule]*ruleBudget)}
	var clients, socks []*config.Rule
	if previous != nil {
		clients, socks = previous.clientRules, previous.socksRules
	}
	initBudgets := func(rules, old []*config.Rule) {
		for i, rule := range rules {
			if rule.MaxSessions <= 0 && (rule.Throttle <= 0 || rule.ThrottleInterval <= 0) {
				continue
			}
			if i < len(old) {
				// Номер строки не является частью политики.
				a, b := *rule, *old[i]
				a.Line, b.Line = 0, 0
				if reflect.DeepEqual(a, b) {
					rs.budgets[rule] = previous.budgets[old[i]]
					continue
				}
			}
			rs.budgets[rule] = new(ruleBudget)
		}
	}
	initBudgets(rs.clientRules, clients)
	initBudgets(rs.socksRules, socks)
	return rs
}

// matchClient оценивает клиентские правила для соединения.
//
// Исход определяет первое подошедшее правило. Если ни одно правило не
// подошло, соединение блокируется.
func (rs *ruleSet) matchClient(src netip.Addr, srcPort uint16, dst netip.AddrPort) decision {
	for _, rule := range rs.clientRules {
		if !rule.From.MatchGeo(src, "", rs.geo) {
			continue
		}
		if !rule.FromPort.Match(srcPort) {
			continue
		}
		if !rule.To.MatchGeo(dst.Addr(), "", rs.geo) || !rule.ToPort.Match(dst.Port()) {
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
		// SOCKS4 не может подтвердить пароль. Совпавшее правило завершает
		// поиск даже при отказе: не переходим к более широкому разрешению.
		if info.ProxyProtocol == config.SocksV4 && len(rule.PasswordFiles) > 0 {
			return decision{Rule: rule}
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
func (rs *ruleSet) acquire(rule *config.Rule) bool { return rs.acquireAttempt(rule, true) }

// Одна авторизованная команда расходует окно частоты правила только один раз.
func (rs *ruleSet) acquireAttempt(rule *config.Rule, charge bool) bool {
	budget := rs.budgets[rule]
	if budget == nil {
		return true
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()

	if rule.MaxSessions > 0 {
		if budget.sessions >= rule.MaxSessions {
			return false
		}
	}
	if charge && rule.Throttle > 0 && rule.ThrottleInterval > 0 {
		state := &budget.throttle
		now := nowSeconds()
		if now >= state.reset {
			*state = throttleState{reset: now + int64(rule.ThrottleInterval)}
		}
		if state.count >= rule.Throttle {
			return false
		}
		state.count++
	}
	if rule.MaxSessions > 0 {
		budget.sessions++
	}
	return true
}

// release возвращает место сессии по правилу.
func (rs *ruleSet) release(rule *config.Rule) {
	budget := rs.budgets[rule]
	if budget == nil || rule.MaxSessions <= 0 {
		return
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.sessions > 0 {
		budget.sessions--
	}
}
