package hostname

import (
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	for _, name := range []string{"Example.COM.", "example.com"} {
		if got, err := Canonical(name); got != "example.com" || err != nil {
			t.Fatalf("%q: %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"", ".", "example.com..", " example.com", "host.test\x00", "a..b", "a/b", "-host", strings.Repeat("x", 64)} {
		if _, err := Canonical(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}
