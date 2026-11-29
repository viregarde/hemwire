package config

import (
	"runtime"
	"strings"
	"testing"
)

func TestParseOverloadLimits(t *testing.T) {
	cfg := parseString(t, "max_connections: 100\nmax_auth: 2\n")
	if cfg.MaxConnections != 100 || cfg.MaxAuth != 2 {
		t.Fatalf("overload limits = %d/%d, want 100/2", cfg.MaxConnections, cfg.MaxAuth)
	}

	defaults := parseString(t, "")
	if defaults.MaxConnections != 32768 {
		t.Fatalf("MaxConnections = %d, want 32768", defaults.MaxConnections)
	}
	if defaults.MaxAuth != runtime.GOMAXPROCS(0) {
		t.Fatalf("MaxAuth = %d, want GOMAXPROCS %d", defaults.MaxAuth, runtime.GOMAXPROCS(0))
	}

	zero := parseString(t, "max_connections: 0\nmax_auth: 0\n")
	if zero.MaxConnections != 0 || zero.MaxAuth != 0 {
		t.Fatalf("explicit zero limits = %d/%d, want 0/0", zero.MaxConnections, zero.MaxAuth)
	}
}

func TestParseOverloadRejectsNegativeLimits(t *testing.T) {
	for _, text := range []string{
		"max_connections: -1\n",
		"max_auth: -1\n",
	} {
		if err := parseStringError(t, text); !strings.Contains(err.Error(), "must not be negative") {
			t.Errorf("error = %v, want negative overload limit", err)
		}
	}
}
