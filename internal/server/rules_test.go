package server

import (
	"testing"

	"hemwire/internal/config"
)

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
	if len(rs.sessions) != 0 || len(rs.throttle) != 0 {
		t.Fatalf("unlimited rule allocated state: sessions=%d throttle=%d", len(rs.sessions), len(rs.throttle))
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
	if len(rs.sessions) != 0 {
		t.Fatalf("active session state = %d, want 0", len(rs.sessions))
	}
	if rs.acquire(rule) {
		t.Fatal("second session in the same interval was accepted")
	}
}
