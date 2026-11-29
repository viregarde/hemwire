package server

import (
	"net/netip"
	"testing"

	"hemwire/internal/config"
	"hemwire/internal/logging"
)

func TestClientRuleLocalPort(t *testing.T) {
	cfg := defaultConfig()
	cfg.ClientRules[0].ToPort = config.PortSpec{Op: config.OpEQ, Port: 1080}
	rs := newRuleSet(cfg)
	ip := netip.MustParseAddr("127.0.0.1")
	for _, port := range []uint16{1080, 1081} {
		d := rs.matchClient(ip, 34567, netip.AddrPortFrom(ip, port))
		if d.Allowed != (port == 1080) {
			t.Errorf("local port %d: allowed=%v", port, d.Allowed)
		}
	}
}

func TestBindPeerMustMatchReservedRule(t *testing.T) {
	cfg := defaultConfig()
	reserved := cfg.SocksRules[0]
	other := *reserved
	other.To = config.Address{Kind: config.KindIP, Addr: netip.MustParseAddr("192.0.2.2")}
	cfg.SocksRules = []*config.Rule{&other, reserved}
	peer := netip.MustParseAddrPort("192.0.2.2:1234")
	info := requestInfo{Host: "peer.example", Command: config.CmdBind}
	for _, action := range []config.Action{config.Pass, config.Block} {
		other.Action = action
		rs := newRuleSet(cfg)
		if rs.bindPeerAllowed(info, peer, reserved) {
			t.Fatal("accepted peer outside reserved rule")
		}
		if !rs.bindPeerAllowed(info, netip.MustParseAddrPort("192.0.2.1:1234"), reserved) {
			t.Fatal("rejected peer matching reserved rule")
		}
	}
}

func TestUDPSourceWithOnlyPort(t *testing.T) {
	a := udpAssociation{manager: &udpManager{server: &Server{logger: logging.NewDiscard()}}, expected: netip.MustParseAddrPort("0.0.0.0:3456")}
	if a.acceptSource(netip.MustParseAddrPort("192.0.2.1:4567")) {
		t.Fatal("accepted wrong source port")
	}
	peer := netip.MustParseAddrPort("192.0.2.1:3456")
	if !a.acceptSource(peer) || a.clientAddress() != peer {
		t.Fatal("expected actual endpoint for replies")
	}
}

func TestRuleBudgetsSurviveReload(t *testing.T) {
	configuration := func() *config.Config {
		cfg := defaultConfig()
		cfg.ClientRules[0].MaxSessions = 1
		cfg.SocksRules[0].Throttle = 1
		cfg.SocksRules[0].ThrottleInterval = 300
		return cfg
	}
	cfg := configuration()
	srv, _ := testServer(t, cfg)
	old := srv.state.Load().rules
	if !old.acquire(cfg.ClientRules[0]) || !old.acquire(cfg.SocksRules[0]) {
		t.Fatal("initial reservation failed")
	}
	next := configuration()
	if err := srv.Reload(next); err != nil {
		t.Fatal(err)
	}
	current := srv.state.Load().rules
	if current.acquire(next.ClientRules[0]) || current.acquire(next.SocksRules[0]) {
		t.Fatal("reload reset a rule budget")
	}
	old.release(cfg.ClientRules[0])
	if !current.acquire(next.ClientRules[0]) {
		t.Fatal("old generation did not return its slot")
	}
}

// TestRuleSetUnlimitedFastPath проверяет, что неограниченное правило не
// создаёт записи в защищённых mutex таблицах.
func TestRuleSetUnlimitedFastPath(t *testing.T) {
	rule := &config.Rule{}
	rs := newRuleSet(&config.Config{SocksRules: []*config.Rule{rule}})
	for i := 0; i < 100; i++ {
		if !rs.acquire(rule) {
			t.Fatal("unlimited rule rejected a session")
		}
		rs.release(rule)
	}
	if len(rs.budgets) != 0 {
		t.Fatalf("unlimited rule allocated state: budgets=%d", len(rs.budgets))
	}
}

// TestRuleSetThrottleDoesNotTrackActiveSessions проверяет, что ограничение
// частоты без session_max не создаёт бессмысленный счётчик активных сессий.
func TestRuleSetThrottleDoesNotTrackActiveSessions(t *testing.T) {
	rule := &config.Rule{Throttle: 1, ThrottleInterval: 60}
	rs := newRuleSet(&config.Config{SocksRules: []*config.Rule{rule}})
	if !rs.acquire(rule) {
		t.Fatal("first throttled session rejected")
	}
	rs.release(rule)
	if rs.budgets[rule].sessions != 0 {
		t.Fatalf("active session state = %d, want 0", rs.budgets[rule].sessions)
	}
	if rs.acquire(rule) {
		t.Fatal("second session in the same interval was accepted")
	}
}
