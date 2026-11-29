package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckConfigCredentials(t *testing.T) {
	if path := os.Getenv("HEMWIRE_TEST_CONFIG"); path != "" {
		flag.CommandLine = flag.NewFlagSet("hemwire", flag.ExitOnError)
		os.Args = []string{"hemwire", "-V", "-f", path, "-p", path + ".pid"}
		main()
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	pass := filepath.Join(dir, "users")
	missing := pass + ".missing"
	if err := os.WriteFile(pass, []byte("alice:password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		global, rule string
		ok           bool
	}{{missing, pass, false}, {pass, missing, false}, {pass, pass, true}} {
		text := fmt.Sprintf("listen:\n  - address: 127.0.0.1\n    port: %d\nlog:\n  file: %s.log\npassword_files: [%s]\nsocks_rules:\n  - action: pass\n    from: 0.0.0.0/0\n    to: 0.0.0.0/0\n    command: [connect]\n    password_files: [%s]\n", ln.Addr().(*net.TCPAddr).Port, path, tc.global, tc.rule)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestCheckConfigCredentials$")
		cmd.Env = append(os.Environ(), "HEMWIRE_TEST_CONFIG="+path)
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.ok || (!tc.ok && !strings.Contains(string(out), missing)) {
			t.Fatalf("check: %v: %s", err, out)
		}
		for _, suffix := range []string{".pid", ".log"} {
			if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
				t.Fatalf("unexpected side effect: %s%s", path, suffix)
			}
		}
	}
}
