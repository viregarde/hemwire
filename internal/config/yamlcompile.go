package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// compile превращает представление файла в скомпилированную конфигурацию.
//
// Значения по умолчанию применяются к тем полям, которые не заданы в
// файле, после чего конфигурация проверяется на непротиворечивость.
func (raw *rawConfig) compile(path string) (*Config, error) {
	cfg := Default()
	cfg.Path = path
	settings := &raw.settings

	if err := settings.applyLog(&cfg.Log); err != nil {
		return nil, err
	}

	if len(settings.Listen) > 0 {
		cfg.Listen = nil
		for i, item := range settings.Listen {
			la, err := item.compile()
			if err != nil {
				return nil, fmt.Errorf("listen[%d]: %w", i, err)
			}
			cfg.Listen = append(cfg.Listen, la)
		}
	}

	cfg.External = append(cfg.External, settings.External...)
	if settings.ExternalRotation != "" {
		switch strings.ToLower(settings.ExternalRotation) {
		case "none", "route", "same-same":
			cfg.ExternalRotation = strings.ToLower(settings.ExternalRotation)
		default:
			return nil, fmt.Errorf("external_rotation: invalid value %q", settings.ExternalRotation)
		}
	}

	if len(settings.SocksAuth) > 0 {
		methods, err := parseMethodList(strings.Join(settings.SocksAuth, " "))
		if err != nil {
			return nil, fmt.Errorf("socks_auth: %w", err)
		}
		cfg.SocksAuth = methods
	}

	cfg.PasswordFiles = append(cfg.PasswordFiles, settings.PasswordFiles...)

	cfg.GeoIPFile = settings.GeoIPFile

	settings.Timeouts.apply(&cfg.Timeout)

	if settings.UDP.PortRange != "" {
		low, high, err := parsePortRange(settings.UDP.PortRange)
		if err != nil {
			return nil, fmt.Errorf("udp.port_range: %w", err)
		}
		cfg.UDPPortLow, cfg.UDPPortHigh = low, high
	}
	if settings.UDP.ConnectDst != nil {
		cfg.UDPConnectDst = *settings.UDP.ConnectDst
	}
	if settings.UDP.MaxResolved != nil {
		cfg.UDPMaxResolved = *settings.UDP.MaxResolved
	}
	if settings.UDP.MaxDestinations != nil {
		cfg.UDPMaxDestinations = *settings.UDP.MaxDestinations
	}
	if settings.UDP.MaxSockets != nil {
		cfg.UDPMaxSockets = *settings.UDP.MaxSockets
	}

	cfg.UserPrivileged = settings.User.Privileged
	cfg.UserUnprivileged = settings.User.Unprivileged
	cfg.MaxSessions = settings.MaxSessions
	if settings.MaxConnections != nil {
		cfg.MaxConnections = *settings.MaxConnections
	}
	if settings.MaxAuth != nil {
		cfg.MaxAuth = *settings.MaxAuth
	}

	clientRules, err := raw.compileRules(raw.ClientRules, ClientRule)
	if err != nil {
		return nil, err
	}
	socksRules, err := raw.compileRules(raw.SocksRules, SocksRule)
	if err != nil {
		return nil, err
	}
	cfg.ClientRules = clientRules
	cfg.SocksRules = socksRules

	if err := cfg.resolve(); err != nil {
		return nil, err
	}
	if err := cfg.loadGeoIP(path); err != nil {
		return nil, err
	}
	return cfg, nil
}

// compile превращает адрес прослушивания в его скомпилированный вид.
func (r rawListen) compile() (ListenAddress, error) {
	la := ListenAddress{
		Address:  r.Address,
		Port:     r.Port,
		Protocol: strings.ToLower(r.Protocol),
	}
	if la.Address == "" {
		return la, fmt.Errorf("missing address")
	}
	if la.Port == 0 {
		la.Port = 1080
	}
	if la.Port < 0 || la.Port > 65535 {
		return la, fmt.Errorf("invalid port %d", la.Port)
	}
	if la.Protocol != "" && la.Protocol != "ipv4" && la.Protocol != "ipv6" {
		return la, fmt.Errorf("invalid protocol %q", r.Protocol)
	}
	if addr, err := netip.ParseAddr(la.Address); err == nil {
		addr = addr.Unmap()
		if (la.Protocol == "ipv4" && !addr.Is4()) || (la.Protocol == "ipv6" && !addr.Is6()) {
			return la, fmt.Errorf("address %s is incompatible with %s", addr, la.Protocol)
		}
		la.Address = addr.String()
	} else {
		la.Interface = la.Address
	}
	return la, nil
}

// applyLog переносит параметры журналирования из представления файла в
// конфигурацию.
//
// Значения проверяются, чтобы ошибка в конфигурации была обнаружена при
// запуске, а не при первой записи в журнал.
func (raw *rawSettings) applyLog(dst *LogConfig) error {
	if raw.Log.Level != "" {
		level := strings.ToLower(raw.Log.Level)
		switch level {
		case "debug", "info", "warn", "warning", "error":
			dst.Level = level
		default:
			return fmt.Errorf("log.level: unknown level %q", raw.Log.Level)
		}
	}

	if raw.Log.Format != "" {
		format := strings.ToLower(raw.Log.Format)
		switch format {
		case "text", "json":
			dst.Format = format
		default:
			return fmt.Errorf("log.format: unknown format %q", raw.Log.Format)
		}
	}

	if raw.Log.ConsoleFormat != "" {
		format := strings.ToLower(raw.Log.ConsoleFormat)
		switch format {
		case "text", "json":
			dst.ConsoleFormat = format
		default:
			return fmt.Errorf("log.console_format: unknown format %q", raw.Log.ConsoleFormat)
		}
	}

	dst.File = raw.Log.File
	dst.Console = raw.Log.Console

	rotation := raw.Log.Rotation
	if rotation.MaxSizeMB < 0 {
		return fmt.Errorf("log.rotation.max_size_mb: negative value")
	}
	if rotation.MaxBackups < 0 {
		return fmt.Errorf("log.rotation.max_backups: negative value")
	}
	if rotation.MaxAgeDays < 0 {
		return fmt.Errorf("log.rotation.max_age_days: negative value")
	}
	dst.Rotation = LogRotation{
		MaxSizeMB:  rotation.MaxSizeMB,
		MaxBackups: rotation.MaxBackups,
		MaxAgeDays: rotation.MaxAgeDays,
		Compress:   rotation.Compress,
	}
	return nil
}

// apply переносит таймауты из представления файла в конфигурацию.
//
// Отсутствующее поле сохраняет значение по умолчанию, а явно заданный ноль
// отключает соответствующий таймаут.
func (r rawTimeouts) apply(t *Timeout) {
	if r.Negotiate != nil {
		t.Negotiate = *r.Negotiate
	}
	if r.Connect != nil {
		t.Connect = *r.Connect
	}
	if r.IO != nil {
		t.IO = *r.IO
		// Если задан общий таймаут, наследуем его вместо встроенного
		// суточного таймаута UDP, пока нет отдельной настройки протокола.
		t.IOUDP = 0
	}
	if r.IOTCP != nil {
		t.ioTCPSet = true
		t.IOTCP = *r.IOTCP
	}
	if r.IOUDP != nil {
		t.ioUDPSet = true
		t.IOUDP = *r.IOUDP
	}
	if r.TCPFinWait != nil {
		t.TCPFinWait = *r.TCPFinWait
	}
}

// compileRules превращает правила из представления файла в правила
// конфигурации.
func (raw *rawConfig) compileRules(items []rawRule, kind RuleType) ([]*Rule, error) {
	var out []*Rule
	for i := range items {
		rule, err := items[i].compile(kind)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", ruleKindName(kind), i, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

// ruleKindName возвращает название вида правила для сообщений об ошибках.
func ruleKindName(kind RuleType) string {
	if kind == ClientRule {
		return "client_rules"
	}
	return "socks_rules"
}

// compile превращает правило из представления файла в правило конфигурации.
func (r *rawRule) compile(kind RuleType) (*Rule, error) {
	rule := &Rule{
		Type:             kind,
		From:             AnyAddress(),
		To:               AnyAddress(),
		FromPort:         AnyPort(),
		ToPort:           AnyPort(),
		Line:             r.Line,
		MaxSessions:      r.SessionMax,
		Throttle:         r.SessionThrottle,
		ThrottleInterval: r.SessionThrottleInterval,
		TimeoutConnect:   r.TimeoutConnect,
		TimeoutIO:        r.TimeoutIO,
		Users:            r.User,
		PasswordFiles:    r.PasswordFiles,
	}

	switch strings.ToLower(r.Action) {
	case "pass":
		rule.Action = Pass
	case "block", "deny":
		rule.Action = Block
	case "":
		return nil, fmt.Errorf("missing action")
	default:
		return nil, fmt.Errorf("invalid action %q, want pass or block", r.Action)
	}

	if r.From != "" {
		addr, err := ParseAddress(r.From)
		if err != nil {
			return nil, fmt.Errorf("from: %w", err)
		}
		rule.From = addr
	}
	if r.To != "" {
		addr, err := ParseAddress(r.To)
		if err != nil {
			return nil, fmt.Errorf("to: %w", err)
		}
		rule.To = addr
	}
	if r.FromPort != "" {
		port, err := ParsePort(r.FromPort)
		if err != nil {
			return nil, fmt.Errorf("from_port: %w", err)
		}
		rule.FromPort = port
	}
	if r.ToPort != "" {
		port, err := ParsePort(r.ToPort)
		if err != nil {
			return nil, fmt.Errorf("to_port: %w", err)
		}
		rule.ToPort = port
	}

	commands, err := parseCommandList(strings.Join(r.Command, " "))
	if err != nil {
		return nil, fmt.Errorf("command: %w", err)
	}
	rule.Commands = commands

	protocols, err := parseProtocolList(strings.Join(r.Protocol, " "))
	if err != nil {
		return nil, fmt.Errorf("protocol: %w", err)
	}
	rule.Protocols = protocols

	proxyProtocols, err := parseProxyProtocolList(strings.Join(r.ProxyProtocol, " "))
	if err != nil {
		return nil, fmt.Errorf("proxy_protocol: %w", err)
	}
	rule.ProxyProtocols = proxyProtocols

	if len(r.SocksAuth) > 0 {
		methods, err := parseMethodList(strings.Join(r.SocksAuth, " "))
		if err != nil {
			return nil, fmt.Errorf("socks_auth: %w", err)
		}
		rule.SocksAuth = methods
	}

	events, err := parseLogList(strings.Join(r.Log, " "))
	if err != nil {
		return nil, fmt.Errorf("log: %w", err)
	}
	rule.LogEvents = events

	if r.UDPPortRange != "" {
		low, high, err := parsePortRange(r.UDPPortRange)
		if err != nil {
			return nil, fmt.Errorf("udp_port_range: %w", err)
		}
		rule.UDPPortLow, rule.UDPPortHigh = low, high
	}

	return rule, nil
}
