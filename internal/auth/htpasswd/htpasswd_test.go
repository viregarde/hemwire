package htpasswd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Тестовые векторы получены эталонными реализациями:
//
//	htpasswd -nbB / -nbm / -nbs / -nbp  (apache2-utils)
//	openssl passwd -apr1                  (OpenSSL)
var vectors = []struct {
	name   string
	scheme Scheme
	hash   string
	pass   string
}{
	{"bcrypt-2y", SchemeBcrypt, "$2y$05$kfh6iir.4Y.4NjynRjqg0O8u/iOnZFcOQ7qQgCPpIRPUY94b.A5Di", "hemwire"},
	{"apr1", SchemeAPR1, "$apr1$dh5XSkJ2$5KDrrTcy2XwHEjFwCq73f.", "my pass"},
	{"apr1-openssl", SchemeAPR1, "$apr1$abcdefgh$6OCyqdzrIelCX7/LTV86J/", "my pass"},
	{"apr1-short-salt", SchemeAPR1, "$apr1$xyz$HXgo9gtz4gpj4JWTLYmjB0", "secret"},
	{"sha1", SchemeSHA1, "{SHA}s3lY8hvguXyCP2PMxFsSNoI1V18=", "sha1pass"},
	{"plain", SchemePlain, "plainpass", "plainpass"},
}

func TestDetectScheme(t *testing.T) {
	for _, v := range vectors {
		got, err := detectScheme(v.hash)
		if err != nil {
			t.Errorf("%s: detectScheme(%q): %v", v.name, v.hash, err)
			continue
		}
		if got != v.scheme {
			t.Errorf("%s: detectScheme(%q) = %v, want %v", v.name, v.hash, got, v.scheme)
		}
	}
}

func TestDetectSchemeErrors(t *testing.T) {
	cases := []string{
		"",
		"$2y$04$tooshort",
		"$apr1$",
		"$apr1$salt$short",
		"$apr1$salt$0123456789012345678901x",
		"$7$xxxx$yyyy",
		"tBQrLOFSb5Fh2", // legacy DES crypt(3)
	}
	for _, h := range cases {
		if _, err := detectScheme(h); err == nil {
			t.Errorf("detectScheme(%q): expected error, got none", h)
		}
	}
}

func TestVerifyKnownUsers(t *testing.T) {
	f, _, err := Parse(strings.NewReader("alice:" + vectors[0].hash + "\nbob:" + vectors[1].hash + "\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if f.Users() != 2 {
		t.Fatalf("Users() = %d, want 2", f.Users())
	}
	if err := f.Verify("alice", vectors[0].pass); err != nil {
		t.Errorf("Verify(alice): %v", err)
	}
	if err := f.Verify("bob", vectors[1].pass); err != nil {
		t.Errorf("Verify(bob): %v", err)
	}
}

func TestVerifyWrongPassword(t *testing.T) {
	f, _, err := Parse(strings.NewReader("alice:" + vectors[0].hash + "\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := f.Verify("alice", "wrong"); err == nil {
		t.Error("Verify with wrong password: expected error, got nil")
	}
}

func TestVerifyUnknownUser(t *testing.T) {
	f, _, err := Parse(strings.NewReader("alice:" + vectors[0].hash + "\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	err = f.Verify("mallory", "whatever")
	if err == nil {
		t.Fatal("Verify with unknown user: expected error, got nil")
	}
	if err != ErrUnknownUser {
		t.Errorf("Verify with unknown user = %v, want ErrUnknownUser", err)
	}
}

func TestParseSkipsCommentsAndBlanks(t *testing.T) {
	f, warnings, err := Parse(strings.NewReader("# comment\n\nalice:" + vectors[0].hash + "\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	if f.Users() != 1 {
		t.Errorf("Users() = %d, want 1", f.Users())
	}
}

func TestParseReportsMalformedLines(t *testing.T) {
	f, _, err := Parse(strings.NewReader("alice:" + vectors[0].hash + "\nbroken-line\n"))
	if err == nil {
		t.Fatal("Parse: expected error for malformed line, got nil")
	}
	if !strings.Contains(err.Error(), "missing ':'") {
		t.Errorf("error = %q, want it to mention the missing separator", err)
	}
	if f.Users() != 1 {
		t.Errorf("Users() = %d, want 1", f.Users())
	}
}

func TestParseUnsupportedSchemeIsWarning(t *testing.T) {
	f, warnings, err := Parse(strings.NewReader("alice:tBQrLOFSb5Fh2\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want 1", warnings)
	}
	if !strings.Contains(warnings[0], "DES crypt") {
		t.Errorf("warning = %q, want it to mention DES crypt", warnings[0])
	}
	if f.Users() != 0 {
		t.Errorf("Users() = %d, want 0", f.Users())
	}
}

func TestLoadFilesMerge(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "a.htpasswd")
	second := filepath.Join(dir, "b.htpasswd")
	if err := os.WriteFile(first, []byte("alice:"+vectors[0].hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("bob:"+vectors[1].hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := LoadFiles([]string{first, second})
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	if f.Users() != 2 {
		t.Fatalf("Users() = %d, want 2", f.Users())
	}
	if !f.Has("alice") || !f.Has("bob") {
		t.Error("merged file is missing users")
	}
	if err := f.Verify("bob", vectors[1].pass); err != nil {
		t.Errorf("Verify(bob): %v", err)
	}
	if got := f.Sources(); len(got) != 2 {
		t.Errorf("Sources() = %v, want 2 entries", got)
	}
}

func TestMalformedKnownHashRejectsMergedFiles(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	if err := os.WriteFile(first, []byte("alice:old-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, hash := range []string{"{SHA}YWJj", "$2y$04$short", vectors[0].hash[:59] + "!", "$apr1$salt$short"} {
		if err := os.WriteFile(second, []byte("alice:"+hash+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if f, err := LoadFiles([]string{first, second}); err == nil || f != nil {
			t.Fatal("malformed override did not reject merged credential set")
		}
	}
}

func TestUnsupportedOverrideDisablesEarlierEntry(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for path, text := range map[string]string{first: "alice:before\nbob:keep\n", second: "alice:$7$unsupported\n"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := LoadFiles([]string{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if f.Has("alice") || !f.Has("bob") || len(f.Warnings()) != 1 {
		t.Fatal("unsupported override must disable only the shadowed entry")
	}
}

func TestLoadFileMissing(t *testing.T) {
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("LoadFile: expected error for missing file")
	}
}

func TestNilFileIsSafe(t *testing.T) {
	var f *File
	if f.Users() != 0 || f.Has("x") {
		t.Error("nil file should report no users")
	}
	if err := f.Verify("x", "y"); err == nil {
		t.Error("nil file Verify should fail")
	}
}
