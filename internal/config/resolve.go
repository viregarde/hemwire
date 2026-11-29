package config

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"
)

// resolve проверяет конфигурацию и подставляет вычисляемые значения.
func (c *Config) resolve() error {
	if len(c.Listen) == 0 {
		// По умолчанию сервер слушает все адреса узла.
		c.Listen = []ListenAddress{{Address: "0.0.0.0", Port: 1080}}
	}
	for i, la := range c.Listen {
		if la.Port <= 0 || la.Port > 65535 {
			return fmt.Errorf("invalid port %d for internal address", la.Port)
		}
		if la.Interface != "" {
			addrs, err := net.InterfaceByName(la.Interface)
			if err != nil {
				return fmt.Errorf("interface %q: %w", la.Interface, err)
			}
			list, err := addrs.Addrs()
			if err != nil {
				return fmt.Errorf("interface %q: %w", la.Interface, err)
			}
			found := false
			for _, a := range list {
				ipnet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				addr, ok := netip.AddrFromSlice(ipnet.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				if la.Protocol == "ipv4" && !addr.Is4() {
					continue
				}
				if la.Protocol == "ipv6" && !addr.Is6() {
					continue
				}
				if !found {
					if addr.Is6() && addr.IsLinkLocalUnicast() {
						addr = addr.WithZone(la.Interface)
					}
					c.Listen[i].Address = addr.String()
					found = true
				}
			}
			if !found {
				return fmt.Errorf("interface %q has no usable address", la.Interface)
			}
		}
	}

	for _, rule := range c.ClientRules {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("line %d: %w", rule.Line, err)
		}
	}
	for _, rule := range c.SocksRules {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("line %d: %w", rule.Line, err)
		}
	}

	if c.UDPPortLow != 0 && c.UDPPortHigh != 0 && c.UDPPortLow > c.UDPPortHigh {
		c.UDPPortLow, c.UDPPortHigh = c.UDPPortHigh, c.UDPPortLow
	}
	// Адреса разбираются один раз при проверке конфигурации: горячий путь
	// исходящих соединений работает с готовыми адресами.
	c.ExternalAddrs = c.ExternalAddrs[:0]
	for _, address := range c.External {
		addr, err := netip.ParseAddr(address)
		if err != nil {
			return fmt.Errorf("external: invalid IP address %q", address)
		}
		c.ExternalAddrs = append(c.ExternalAddrs, addr.Unmap())
	}
	for _, value := range []int{c.Timeout.Negotiate, c.Timeout.Connect, c.Timeout.IO, c.Timeout.IOTCP, c.Timeout.IOUDP, c.Timeout.TCPFinWait, c.Timeout.TCPKeepAlive} {
		if !validSeconds(value) {
			return fmt.Errorf("timeouts: seconds out of range: %d", value)
		}
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("max_sessions must not be negative")
	}
	if c.MaxConnections < 0 {
		return fmt.Errorf("max_connections must not be negative")
	}
	if c.MaxAuth < 0 {
		return fmt.Errorf("max_auth must not be negative")
	}
	if c.UDPMaxResolved < 0 {
		return fmt.Errorf("udp.max_resolved must not be negative")
	}
	if c.UDPMaxDestinations < 0 {
		return fmt.Errorf("udp.max_destinations must not be negative")
	}
	if c.UDPMaxSockets < 0 {
		return fmt.Errorf("udp.max_sockets must not be negative")
	}
	return nil
}

func validSeconds(n int) bool { return n >= 0 && int64(n) <= math.MaxInt64/int64(time.Second) }

// validate проверяет непротиворечивость правила.
func (r *Rule) validate() error {
	if err := r.ValidateReplyPolicy(); err != nil {
		return err
	}
	if r.Type == ClientRule {
		if len(r.Commands) > 0 {
			return fmt.Errorf("client rules cannot restrict the command")
		}
		if len(r.ProxyProtocols) > 0 {
			return fmt.Errorf("client rules cannot restrict the proxy protocol")
		}
		if len(r.Users) > 0 {
			return fmt.Errorf("client rules cannot restrict the user")
		}
	}
	if !validSeconds(r.TimeoutIO) || !validSeconds(r.TimeoutConnect) || !validSeconds(r.ThrottleInterval) {
		return fmt.Errorf("rule timeout or throttle interval out of range")
	}
	if r.MaxSessions < 0 {
		return fmt.Errorf("negative session limit")
	}
	if r.Throttle < 0 {
		return fmt.Errorf("negative throttle")
	}
	if r.Throttle > 0 && r.ThrottleInterval <= 0 {
		return fmt.Errorf("throttle without an interval")
	}
	return nil
}

// ValidateReplyPolicy отклоняет ограничения, которые сервер не может
// применить после согласования. Используется и для программной конфигурации.
func (r *Rule) ValidateReplyPolicy() error {
	if r.Type == ClientRule && (len(r.PasswordFiles) > 0 || len(r.SocksAuth) > 0 || len(r.Protocols) > 0 || r.TimeoutIO != 0 || r.TimeoutConnect != 0 || r.UDPPortLow != 0 || r.UDPPortHigh != 0) {
		return fmt.Errorf("password_files, socks_auth, protocol, timeouts and udp_port_range belong in socks_rules, not client_rules")
	}
	for _, cmd := range r.Commands {
		if cmd == CmdBindReply {
			return fmt.Errorf("command bindreply is not supported")
		}
	}
	if r.Type == SocksRule && len(r.PasswordFiles) > 0 && r.MatchesCommand(CmdUDPReply) && r.MatchesProtocol(ProtoUDP) && r.MatchesProxyProtocol(SocksV5) {
		return fmt.Errorf("password_files cannot be enforced for udpreply: restrict command or protocol")
	}
	return nil
}

// InterfaceAddresses возвращает адреса заданного интерфейса.
func InterfaceAddresses(name string) ([]netip.Addr, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	list, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range list {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok {
			continue
		}
		out = append(out, addr.Unmap())
	}
	return out, nil
}

// String возвращает сводку конфигурации.
func (c *Config) String() string {
	var b strings.Builder
	b.WriteString("listen: ")
	for i, la := range c.Listen {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(la.String())
	}
	b.WriteString("\nsocks_auth: ")
	b.WriteString(strings.Join(c.SocksAuth, " "))
	b.WriteString("\nclient rules: ")
	b.WriteString(fmt.Sprint(len(c.ClientRules)))
	b.WriteString("\nsocks rules: ")
	b.WriteString(fmt.Sprint(len(c.SocksRules)))
	return b.String()
}
