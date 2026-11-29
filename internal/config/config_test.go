package config

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// parseString разбирает конфигурацию из строки.
func parseString(t *testing.T, text string) *Config {
	t.Helper()
	cfg, err := ParseReader(strings.NewReader(text), "test.yaml")
	if err != nil {
		t.Fatalf("ParseReader: %v", err)
	}
	return cfg
}

// parseStringError разбирает конфигурацию, которая должна завершиться
// ошибкой.
func parseStringError(t *testing.T, text string) error {
	t.Helper()
	_, err := ParseReader(strings.NewReader(text), "test.yaml")
	if err == nil {
		t.Fatal("ParseReader: expected error, got nil")
	}
	return err
}

func TestParseMinimal(t *testing.T) {
	cfg := parseString(t, "listen:\n  - address: 127.0.0.1\n    port: 1080\n")
	if len(cfg.Listen) != 1 {
		t.Fatalf("Internal = %v, want 1 entry", cfg.Listen)
	}
	if cfg.Listen[0].Address != "127.0.0.1" || cfg.Listen[0].Port != 1080 {
		t.Errorf("Internal[0] = %+v", cfg.Listen[0])
	}
}

func TestListenInterfaceAndFamily(t *testing.T) {
	parseStringError(t, "listen:\n  - address: no-such-hemwire-interface\n")
	parseStringError(t, "listen:\n  - address: 127.0.0.1\n    protocol: ipv6\n")
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := InterfaceAddresses(iface.Name)
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range addrs {
			if !ip.Is4() {
				continue
			}
			cfg := parseString(t, "listen:\n  - address: "+iface.Name+"\n    protocol: ipv4\n")
			if l := cfg.Listen[0]; l.Interface != iface.Name || l.Address != ip.String() {
				t.Fatalf("resolved listener = %+v, want %s on %s", l, ip, iface.Name)
			}
			return
		}
	}
	t.Skip("no IPv4 loopback interface")
}

func TestProtocolIdleTimeoutInheritance(t *testing.T) {
	for _, tc := range []struct {
		text     string
		tcp, udp time.Duration
	}{
		{"", 0, 24 * time.Hour},
		{"timeouts: {io: 60}", time.Minute, time.Minute},
		{"timeouts: {io: 60, io_tcp: 0}", 0, time.Minute},
		{"timeouts: {io: 60, io_udp: 0}", time.Minute, 0},
	} {
		tm := parseString(t, tc.text).Timeout
		if gotTCP, gotUDP := tm.IODuration(false), tm.IODuration(true); gotTCP != tc.tcp || gotUDP != tc.udp {
			t.Errorf("%q: TCP/UDP = %v/%v, want %v/%v", tc.text, gotTCP, gotUDP, tc.tcp, tc.udp)
		}
	}
}

func TestParseEmpty(t *testing.T) {
	cfg := parseString(t, "")
	if len(cfg.Listen) != 1 {
		t.Fatalf("Internal = %v, want 1 entry", cfg.Listen)
	}
	if cfg.Listen[0].Port != 1080 {
		t.Errorf("default port = %d, want 1080", cfg.Listen[0].Port)
	}
}

func TestParseSingleDocument(t *testing.T) {
	const first = "socks_auth: [username]\n"
	parseString(t, first+"...\n# end\n")
	for _, tail := range []string{"---\n", "---\nsocks_auth: [none]\n", "---\n[unterminated\n"} {
		parseStringError(t, first+tail)
	}
}

func TestRejectIneffectiveConfiguration(t *testing.T) {
	for _, text := range []string{"max_sessions: -1", "timeouts: {connect: -1}", "socks_auth: []", "external: [bad-ip]", "client_rules: [{action: pass, socks_auth: [username]}]", "client_rules: [{action: pass, password_files: [/invalid]}]"} {
		parseStringError(t, text)
	}
	for _, name := range []string{"Example.COM.", ".Example.COM.", "localhost"} {
		a, err := ParseAddress(name)
		if err != nil || !a.Match(netip.Addr{}, strings.ToLower(strings.Trim(name, "."))) {
			t.Errorf("host rule %q: %v %v", name, a, err)
		}
	}
	if _, err := ParseAddress("[2001:db8::]/32"); err != nil {
		t.Error(err)
	}
	if n, ok := lookupService("http-alt"); ok {
		spec, err := ParsePort("http-alt")
		if err != nil || !spec.Match(n) {
			t.Errorf("service: %v %v", spec, err)
		}
	}
}

func TestSystemdProfileListensOnlyOnLoopback(t *testing.T) {
	cfg, err := Parse(filepath.Join("..", "..", "systemd", "hemwire.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, listener := range cfg.Listen {
		addr, err := netip.ParseAddr(listener.Address)
		if err != nil || !addr.IsLoopback() {
			t.Fatalf("systemd listener is not loopback: %v", listener)
		}
	}
}

func TestParseComments(t *testing.T) {
	cfg := parseString(t, "# a comment\nlisten:\n  - address: 127.0.0.1 # trailing\n")
	if len(cfg.Listen) != 1 {
		t.Fatalf("Internal = %v, want 1 entry", cfg.Listen)
	}
}

func TestParseUnknownKey(t *testing.T) {
	err := parseStringError(t, "nosuchkey: 1\n")
	if !strings.Contains(err.Error(), "nosuchkey") {
		t.Errorf("error = %q, want it to mention the unknown key", err)
	}
}

func TestParseUnknownNestedKey(t *testing.T) {
	cases := []string{
		"timeouts:\n  nosuch: 1\n",
		"udp:\n  nosuch: 1\n",
		"user:\n  nosuch: 1\n",
		"listen:\n  - address: 1.2.3.4\n    nosuch: 1\n",
	}
	for _, text := range cases {
		err := parseStringError(t, text)
		if !strings.Contains(err.Error(), "unknown parameter") {
			t.Errorf("error = %q, want it to mention the unknown parameter", err)
		}
	}
}

func TestParseUnknownKeyInRule(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: pass\n    nosuchkey: 1\n")
	if !strings.Contains(err.Error(), "nosuchkey") {
		t.Errorf("error = %q, want it to mention the unknown key", err)
	}
}

func TestParseInvalidYAML(t *testing.T) {
	err := parseStringError(t, "listen: [\n")
	if err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestParseTimeouts(t *testing.T) {
	cfg := parseString(t, `
timeouts:
  negotiate: 10
  connect: 20
  io: 30
  io_tcp: 40
  io_udp: 50
  tcp_fin_wait: 60
  tcp_keepalive: 70
`)
	if cfg.Timeout.Negotiate != 10 {
		t.Errorf("Negotiate = %d, want 10", cfg.Timeout.Negotiate)
	}
	if cfg.Timeout.Connect != 20 {
		t.Errorf("Connect = %d, want 20", cfg.Timeout.Connect)
	}
	if cfg.Timeout.IO != 30 {
		t.Errorf("IO = %d, want 30", cfg.Timeout.IO)
	}
	if cfg.Timeout.IOTCP != 40 {
		t.Errorf("IOTCP = %d, want 40", cfg.Timeout.IOTCP)
	}
	if cfg.Timeout.IOUDP != 50 {
		t.Errorf("IOUDP = %d, want 50", cfg.Timeout.IOUDP)
	}
	if cfg.Timeout.TCPFinWait != 60 {
		t.Errorf("TCPFinWait = %d, want 60", cfg.Timeout.TCPFinWait)
	}
	if cfg.Timeout.TCPKeepAlive != 70 {
		t.Errorf("TCPKeepAlive = %d, want 70", cfg.Timeout.TCPKeepAlive)
	}
}

func TestParseTimeoutsKeepAliveDefault(t *testing.T) {
	cfg := parseString(t, "listen:\n  - address: 127.0.0.1\n    port: 1080\n")
	if cfg.Timeout.TCPKeepAlive != 60 {
		t.Errorf("TCPKeepAlive = %d, want the default 60", cfg.Timeout.TCPKeepAlive)
	}
	cfg = parseString(t, "timeouts:\n  tcp_keepalive: 0\n")
	if cfg.Timeout.TCPKeepAlive != 0 {
		t.Errorf("TCPKeepAlive = %d, want the explicit zero", cfg.Timeout.TCPKeepAlive)
	}
}

func TestParseTimeoutsExplicitZero(t *testing.T) {
	cfg := parseString(t, `
timeouts:
  negotiate: 0
  connect: 0
  io: 0
  io_tcp: 0
  io_udp: 0
  tcp_fin_wait: 0
  tcp_keepalive: 0
`)
	if cfg.Timeout.Negotiate != 0 || cfg.Timeout.Connect != 0 ||
		cfg.Timeout.IO != 0 || cfg.Timeout.IOTCP != 0 ||
		cfg.Timeout.IOUDP != 0 || cfg.Timeout.TCPFinWait != 0 ||
		cfg.Timeout.TCPKeepAlive != 0 {
		t.Fatalf("explicit zero timeouts were not preserved: %+v", cfg.Timeout)
	}
}

func TestParseMethods(t *testing.T) {
	cfg := parseString(t, "socks_auth: [username, none]\n")
	if len(cfg.SocksAuth) != 2 || cfg.SocksAuth[0] != "username" || cfg.SocksAuth[1] != "none" {
		t.Errorf("SocksAuth = %v, want [username none]", cfg.SocksAuth)
	}
}

func TestParseUnsupportedMethod(t *testing.T) {
	err := parseStringError(t, "socks_auth: [nosuchmethod]\n")
	if !strings.Contains(err.Error(), "unsupported authentication method") {
		t.Errorf("error = %q, want it to mention the unsupported method", err)
	}
}

func TestParseLog(t *testing.T) {
	cfg := parseString(t, `
log:
  level: debug
  format: text
  file: /var/log/hemwire/hemwire.log
  console: true
  console_format: json
  rotation:
    max_size_mb: 50
    max_backups: 5
    max_age_days: 7
    compress: true
`)
	if cfg.Log.Level != "debug" {
		t.Errorf("Level = %q, want debug", cfg.Log.Level)
	}
	if cfg.Log.Format != "text" {
		t.Errorf("Format = %q, want text", cfg.Log.Format)
	}
	if cfg.Log.File != "/var/log/hemwire/hemwire.log" {
		t.Errorf("File = %q", cfg.Log.File)
	}
	if !cfg.Log.Console {
		t.Error("Console = false, want true")
	}
	if cfg.Log.ConsoleFormat != "json" {
		t.Errorf("ConsoleFormat = %q, want json", cfg.Log.ConsoleFormat)
	}
	if cfg.Log.Rotation.MaxSizeMB != 50 {
		t.Errorf("MaxSizeMB = %d, want 50", cfg.Log.Rotation.MaxSizeMB)
	}
	if cfg.Log.Rotation.MaxBackups != 5 {
		t.Errorf("MaxBackups = %d, want 5", cfg.Log.Rotation.MaxBackups)
	}
	if cfg.Log.Rotation.MaxAgeDays != 7 {
		t.Errorf("MaxAgeDays = %d, want 7", cfg.Log.Rotation.MaxAgeDays)
	}
	if !cfg.Log.Rotation.Compress {
		t.Error("Compress = false, want true")
	}
}

func TestParseLogDefaults(t *testing.T) {
	cfg := parseString(t, "listen:\n  - address: 127.0.0.1\n")
	if cfg.Log.Level != "info" {
		t.Errorf("Level = %q, want info", cfg.Log.Level)
	}
	if cfg.Log.Format != "json" {
		t.Errorf("Format = %q, want json", cfg.Log.Format)
	}
	if cfg.Log.File != "" {
		t.Errorf("File = %q, want empty", cfg.Log.File)
	}
}

func TestParseLogInvalidLevel(t *testing.T) {
	err := parseStringError(t, "log:\n  level: nosuchlevel\n")
	if !strings.Contains(err.Error(), "log.level") {
		t.Errorf("error = %q, want it to mention the parameter", err)
	}
}

func TestParseLogInvalidFormat(t *testing.T) {
	err := parseStringError(t, "log:\n  format: nosuchformat\n")
	if !strings.Contains(err.Error(), "log.format") {
		t.Errorf("error = %q, want it to mention the parameter", err)
	}
}

func TestParseLogNegativeRotation(t *testing.T) {
	err := parseStringError(t, "log:\n  rotation:\n    max_size_mb: -1\n")
	if !strings.Contains(err.Error(), "max_size_mb") {
		t.Errorf("error = %q, want it to mention the parameter", err)
	}
}

func TestParseLogUnknownKey(t *testing.T) {
	err := parseStringError(t, "log:\n  nosuchkey: 1\n")
	if !strings.Contains(err.Error(), "unknown parameter") {
		t.Errorf("error = %q, want it to mention the unknown parameter", err)
	}
}

func TestParseLogUnknownRotationKey(t *testing.T) {
	err := parseStringError(t, "log:\n  rotation:\n    nosuchkey: 1\n")
	if !strings.Contains(err.Error(), "unknown parameter") {
		t.Errorf("error = %q, want it to mention the unknown parameter", err)
	}
}

func TestParseClientRules(t *testing.T) {
	cfg := parseString(t, `
client_rules:
  - action: pass
    from: 10.0.0.0/8
    from_port: "1-65535"
    to: 0.0.0.0/0
  - action: block
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    log: [connect, error]
`)
	if len(cfg.ClientRules) != 2 {
		t.Fatalf("ClientRules = %d, want 2", len(cfg.ClientRules))
	}
	first := cfg.ClientRules[0]
	if first.Action != Pass {
		t.Errorf("rule 0 action = %v, want pass", first.Action)
	}
	if first.From.Kind != KindNetwork {
		t.Errorf("rule 0 from kind = %v, want network", first.From.Kind)
	}
	if first.FromPort.Op != OpRange || first.FromPort.Low != 1 || first.FromPort.High != 65535 {
		t.Errorf("rule 0 from port = %+v", first.FromPort)
	}
	if first.To.Kind != KindAny {
		t.Errorf("rule 0 to kind = %v, want any", first.To.Kind)
	}
	if first.Line == 0 {
		t.Error("rule 0 has no line number")
	}
	second := cfg.ClientRules[1]
	if second.Action != Block {
		t.Errorf("rule 1 action = %v, want block", second.Action)
	}
	if len(second.LogEvents) != 2 {
		t.Errorf("rule 1 log events = %v, want 2", second.LogEvents)
	}
}

func TestParseSocksRules(t *testing.T) {
	cfg := parseString(t, `
socks_rules:
  - action: pass
    from: 10.0.0.0/8
    to: .example.com
    to_port: http
    log: [connect, error]
  - action: block
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    command: [bind]
    protocol: [tcp, udp]
    proxy_protocol: [socks_v4, socks_v5]
`)
	if len(cfg.SocksRules) != 2 {
		t.Fatalf("SocksRules = %d, want 2", len(cfg.SocksRules))
	}
	first := cfg.SocksRules[0]
	if first.To.Kind != KindDomain || first.To.Name != "example.com" {
		t.Errorf("rule 0 to = %+v, want domain example.com", first.To)
	}
	if first.ToPort.Op != OpEQ || first.ToPort.Port != 80 {
		t.Errorf("rule 0 to port = %+v, want 80", first.ToPort)
	}
	second := cfg.SocksRules[1]
	if len(second.Commands) != 1 || second.Commands[0] != CmdBind {
		t.Errorf("rule 1 commands = %v, want [bind]", second.Commands)
	}
	if len(second.Protocols) != 2 {
		t.Errorf("rule 1 protocols = %v, want 2", second.Protocols)
	}
	if len(second.ProxyProtocols) != 2 {
		t.Errorf("rule 1 proxy protocols = %v, want 2", second.ProxyProtocols)
	}
}

func TestParseRuleMissingAction(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - from: 0.0.0.0/0\n")
	if !strings.Contains(err.Error(), "missing action") {
		t.Errorf("error = %q, want it to mention the missing action", err)
	}
}

func TestParseRuleInvalidAction(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: maybe\n")
	if !strings.Contains(err.Error(), "invalid action") {
		t.Errorf("error = %q, want it to mention the invalid action", err)
	}
}

func TestParseRuleInvalidAddress(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: pass\n    from: 300.1.1.1\n")
	if err == nil {
		t.Fatal("expected error for an invalid address")
	}
}

func TestParseRuleInvalidPort(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: pass\n    to_port: \"not-a-port\"\n")
	if err == nil {
		t.Fatal("expected error for an invalid port")
	}
}

func TestParseRuleInvalidCommand(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: pass\n    command: [nosuchcommand]\n")
	if !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("error = %q, want it to mention the unknown command", err)
	}
}

func TestParseRuleInvalidLogEvent(t *testing.T) {
	err := parseStringError(t, "socks_rules:\n  - action: pass\n    log: [nosuchevent]\n")
	if !strings.Contains(err.Error(), "unknown log event") {
		t.Errorf("error = %q, want it to mention the unknown log event", err)
	}
}

func TestParsePasswordFiles(t *testing.T) {
	cfg := parseString(t, "password_files: [/etc/a.htpasswd, /etc/b.htpasswd]\n")
	if len(cfg.PasswordFiles) != 2 {
		t.Fatalf("PasswordFiles = %v, want 2 entries", cfg.PasswordFiles)
	}
}

func TestParseRulePasswordFile(t *testing.T) {
	cfg := parseString(t, `
socks_rules:
  - action: pass
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    command: [connect]
    password_files: [/etc/vip.htpasswd]
`)
	if len(cfg.SocksRules) != 1 {
		t.Fatalf("SocksRules = %d, want 1", len(cfg.SocksRules))
	}
	if len(cfg.SocksRules[0].PasswordFiles) != 1 {
		t.Errorf("rule password files = %v, want 1", cfg.SocksRules[0].PasswordFiles)
	}
}

func TestReplyPolicyValidation(t *testing.T) {
	const rule = "socks_rules:\n  - action: pass\n"
	const files = "    password_files: [/etc/users]\n"
	for _, tc := range []struct{ fields, want string }{
		{"    command: [bind, bindreply]\n", "bindreply"},
		{files, "udpreply"},
		{files + "    command: [connect, udpreply]\n", "udpreply"},
	} {
		if err := parseStringError(t, rule+tc.fields); !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v, want %s", err, tc.want)
		}
	}
	parseString(t, rule+files+"    protocol: [tcp]\n")
	parseString(t, rule+files+"    command: [udpassociate]\n")
}

func TestParseUDP(t *testing.T) {
	cfg := parseString(t, "udp:\n  port_range: 1024-65535\n  connect_dst: false\n  max_destinations: 64\n  max_sockets: 1024\n")
	if cfg.UDPPortLow != 1024 || cfg.UDPPortHigh != 65535 {
		t.Errorf("udp port range = %d-%d, want 1024-65535", cfg.UDPPortLow, cfg.UDPPortHigh)
	}
	if cfg.UDPConnectDst {
		t.Error("UDPConnectDst = true, want false")
	}
	if cfg.UDPMaxDestinations != 64 || cfg.UDPMaxSockets != 1024 {
		t.Errorf("UDP limits = %d/%d, want 64/1024", cfg.UDPMaxDestinations, cfg.UDPMaxSockets)
	}
}

func TestParseUDPLimitDefaultsAndZero(t *testing.T) {
	defaults := parseString(t, "")
	if defaults.UDPMaxDestinations != 256 || defaults.UDPMaxSockets != 4096 {
		t.Fatalf("default UDP limits = %d/%d, want 256/4096", defaults.UDPMaxDestinations, defaults.UDPMaxSockets)
	}
	zero := parseString(t, "udp:\n  max_destinations: 0\n  max_sockets: 0\n")
	if zero.UDPMaxDestinations != 0 || zero.UDPMaxSockets != 0 {
		t.Fatalf("explicit zero UDP limits = %d/%d, want 0/0", zero.UDPMaxDestinations, zero.UDPMaxSockets)
	}
}

func TestParseUDPRejectsNegativeLimits(t *testing.T) {
	for _, text := range []string{
		"udp:\n  max_destinations: -1\n",
		"udp:\n  max_sockets: -1\n",
	} {
		if err := parseStringError(t, text); !strings.Contains(err.Error(), "must not be negative") {
			t.Errorf("error = %v, want negative UDP limit", err)
		}
	}
}

func TestParseUser(t *testing.T) {
	cfg := parseString(t, "user:\n  privileged: root\n  unprivileged: nobody\n")
	if cfg.UserPrivileged != "root" {
		t.Errorf("UserPrivileged = %q, want root", cfg.UserPrivileged)
	}
	if cfg.UserUnprivileged != "nobody" {
		t.Errorf("UserUnprivileged = %q, want nobody", cfg.UserUnprivileged)
	}
}

func TestParseExternal(t *testing.T) {
	cfg := parseString(t, "external: [192.168.1.1, 192.168.1.2]\nexternal_rotation: same-same\n")
	if len(cfg.External) != 2 {
		t.Errorf("External = %v, want 2 entries", cfg.External)
	}
	if cfg.ExternalRotation != "same-same" {
		t.Errorf("ExternalRotation = %q, want same-same", cfg.ExternalRotation)
	}
}

func TestParseInvalidRotation(t *testing.T) {
	err := parseStringError(t, "external_rotation: sometimes\n")
	if !strings.Contains(err.Error(), "external_rotation") {
		t.Errorf("error = %q, want it to mention the parameter", err)
	}
}

func TestParseSessionLimits(t *testing.T) {
	cfg := parseString(t, `
max_sessions: 1000
socks_rules:
  - action: pass
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    session_max: 10
    session_throttle: 5
    session_throttle_interval: 60
`)
	if cfg.MaxSessions != 1000 {
		t.Errorf("MaxSessions = %d, want 1000", cfg.MaxSessions)
	}
	rule := cfg.SocksRules[0]
	if rule.MaxSessions != 10 {
		t.Errorf("rule MaxSessions = %d, want 10", rule.MaxSessions)
	}
	if rule.Throttle != 5 || rule.ThrottleInterval != 60 {
		t.Errorf("rule throttle = %d/%d, want 5/60", rule.Throttle, rule.ThrottleInterval)
	}
}

func TestParseRuleTimeouts(t *testing.T) {
	cfg := parseString(t, `
socks_rules:
  - action: pass
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    timeout_connect: 15
    timeout_io: 25
    udp_port_range: 2000-3000
`)
	rule := cfg.SocksRules[0]
	if rule.TimeoutConnect != 15 {
		t.Errorf("rule TimeoutConnect = %d, want 15", rule.TimeoutConnect)
	}
	if rule.TimeoutIO != 25 {
		t.Errorf("rule TimeoutIO = %d, want 25", rule.TimeoutIO)
	}
	if rule.UDPPortLow != 2000 || rule.UDPPortHigh != 3000 {
		t.Errorf("rule udp port range = %d-%d, want 2000-3000", rule.UDPPortLow, rule.UDPPortHigh)
	}
}

func TestParseRuleUsers(t *testing.T) {
	cfg := parseString(t, `
socks_rules:
  - action: pass
    from: 0.0.0.0/0
    to: 0.0.0.0/0
    user: [alice, bob]
`)
	if len(cfg.SocksRules[0].Users) != 2 {
		t.Errorf("rule users = %v, want 2", cfg.SocksRules[0].Users)
	}
}

func TestParseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hemwire.yaml")
	text := "listen:\n  - address: 127.0.0.1\n    port: 1080\nsocks_auth: [username]\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Path != path {
		t.Errorf("Path = %q, want %q", cfg.Path, path)
	}
}

func TestParseIPv6ListenAddress(t *testing.T) {
	cfg := parseString(t, "listen:\n  - address: \"::1\"\n    port: 1080\n")
	if len(cfg.Listen) != 1 {
		t.Fatalf("Internal = %v, want 1 entry", cfg.Listen)
	}
	if cfg.Listen[0].Address != "::1" {
		t.Errorf("Address = %q, want ::1", cfg.Listen[0].Address)
	}
}

func TestParseIPv6Address(t *testing.T) {
	addr, err := ParseAddress("2001:db8::1")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindIP || addr.Addr.String() != "2001:db8::1" {
		t.Errorf("address = %+v, want the IPv6 address", addr)
	}
}

func TestParseIPv6Network(t *testing.T) {
	addr, err := ParseAddress("2001:db8::/32")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindNetwork {
		t.Errorf("kind = %v, want network", addr.Kind)
	}
}

func TestAddressMatchIPv6(t *testing.T) {
	addr, err := ParseAddress("2001:db8::/32")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if !addr.Match(netip.MustParseAddr("2001:db8::1"), "") {
		t.Error("the address should match the network")
	}
	if addr.Match(netip.MustParseAddr("2001:db9::1"), "") {
		t.Error("the address should not match another network")
	}
	if addr.Match(netip.MustParseAddr("192.168.0.1"), "") {
		t.Error("an IPv4 address should not match an IPv6 network")
	}
}

func TestParseZeroSlashZeroIsAny(t *testing.T) {
	addr, err := ParseAddress("0/0")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindAny {
		t.Errorf("kind = %v, want any", addr.Kind)
	}
	if !addr.Match(netip.MustParseAddr("192.168.0.1"), "") {
		t.Error("the address should match an IPv4 address")
	}
	if !addr.Match(netip.MustParseAddr("2001:db8::1"), "") {
		t.Error("the address should match an IPv6 address")
	}
}

// TestParseMappedIPv4Address проверяет, что IPv4-mapped адрес IPv6
// приводится к каноническому виду IPv4.
//
// Сетевой стек устанавливает соединение с IPv4-назначением, поэтому и
// правила, и протокол должны использовать одинаковое представление адреса.
func TestParseMappedIPv4Address(t *testing.T) {
	addr, err := ParseAddress("::ffff:127.0.0.1")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindIP {
		t.Fatalf("kind = %v, want IP", addr.Kind)
	}
	if !addr.Addr.Is4() || addr.Addr.String() != "127.0.0.1" {
		t.Errorf("address = %v, want 127.0.0.1", addr.Addr)
	}
}

// TestParseMappedIPv4Network проверяет разбор сети IPv4-mapped.
//
// Сеть «::ffff:127.0.0.0/104» покрывает те же адреса, что и
// «127.0.0.0/8», поэтому она приводится к каноническому виду IPv4.
func TestParseMappedIPv4Network(t *testing.T) {
	addr, err := ParseAddress("::ffff:127.0.0.0/104")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindNetwork {
		t.Fatalf("kind = %v, want network", addr.Kind)
	}
	if !addr.Prefix.Addr().Is4() {
		t.Errorf("prefix address = %v, want an IPv4 address", addr.Prefix.Addr())
	}
	if addr.Prefix.Bits() != 8 {
		t.Errorf("prefix bits = %d, want 8", addr.Prefix.Bits())
	}
	if addr.Prefix.String() != "127.0.0.0/8" {
		t.Errorf("prefix = %v, want 127.0.0.0/8", addr.Prefix)
	}
}

// TestParseAmbiguousMappedNetwork проверяет, что неоднозначная сеть
// отклоняется с понятной ошибкой.
//
// Префикс «::ffff:0:0/95» покрывает и IPv4-адреса, и настоящие адреса
// IPv6, поэтому его нельзя привести к одному семейству.
func TestParseAmbiguousMappedNetwork(t *testing.T) {
	if _, err := ParseAddress("::ffff:0:0/95"); err == nil {
		t.Fatal("expected an error for an ambiguous network")
	}
}

// TestAddressMatchMappedIPv4 проверяет, что IPv4-mapped адрес и обычный
// IPv4-адрес проверяются одинаково.
func TestAddressMatchMappedIPv4(t *testing.T) {
	network, err := ParseAddress("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	if !network.Match(mapped, "") {
		t.Error("the mapped address should match the IPv4 network")
	}
	if !network.Match(netip.MustParseAddr("127.0.0.1"), "") {
		t.Error("the IPv4 address should match the IPv4 network")
	}

	exact, err := ParseAddress("127.0.0.1")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if !exact.Match(mapped, "") {
		t.Error("the mapped address should match the exact IPv4 address")
	}
}

// TestAddressMatchIPv6MappedDoesNotMatchIPv6Network проверяет, что
// канонизация не меняет поведение настоящих адресов IPv6.
func TestAddressMatchIPv6MappedDoesNotMatchIPv6Network(t *testing.T) {
	network, err := ParseAddress("2001:db8::/32")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if !network.Match(netip.MustParseAddr("2001:db8::1"), "") {
		t.Error("the address should match the IPv6 network")
	}
	if network.Match(netip.MustParseAddr("::ffff:127.0.0.1"), "") {
		t.Error("the mapped address should not match the IPv6 network")
	}
}

func TestParsePortSpecs(t *testing.T) {
	cases := []struct {
		spec string
		op   PortOp
		port uint16
	}{
		{"80", OpEQ, 80},
		{"=80", OpEQ, 80},
		{"!=80", OpNE, 80},
		{">=80", OpGE, 80},
		{"<=80", OpLE, 80},
		{">80", OpGT, 80},
		{"<80", OpLT, 80},
		{"1-65535", OpRange, 1},
	}
	for _, c := range cases {
		port, err := ParsePort(c.spec)
		if err != nil {
			t.Errorf("ParsePort(%q): %v", c.spec, err)
			continue
		}
		if port.Op != c.op {
			t.Errorf("ParsePort(%q).Op = %v, want %v", c.spec, port.Op, c.op)
		}
		if c.op != OpRange && port.Port != c.port {
			t.Errorf("ParsePort(%q).Port = %d, want %d", c.spec, port.Port, c.port)
		}
	}
}

func TestParsePortServiceName(t *testing.T) {
	port, err := ParsePort("http")
	if err != nil {
		t.Fatalf("ParsePort: %v", err)
	}
	if port.Op != OpEQ || port.Port != 80 {
		t.Errorf("ParsePort(http) = %+v, want port 80", port)
	}
}
