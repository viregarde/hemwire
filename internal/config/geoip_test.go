package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// geoIPExample — путь к базе, поставляемой с проектом.
const geoIPExample = "../../example/geoip.dat"

// geoVarintBytes кодирует число переменной длины, как в protobuf.
func geoVarintBytes(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

// geoField собирает поле с префиксом длины.
func geoField(field int, value []byte) []byte {
	out := geoVarintBytes(uint64(field)<<3 | 2)
	out = append(out, geoVarintBytes(uint64(len(value)))...)
	return append(out, value...)
}

// buildGeoEntry собирает запись базы GeoIP в формате GeoIPList.
//
// Запись содержит код страны и список сетей: каждая сеть задана адресом и
// длиной префикса.
func buildGeoEntry(code string, nets []string) []byte {
	entry := geoField(1, []byte(code))
	for _, net := range nets {
		addr, bits, _ := strings.Cut(net, "/")
		var prefixLen int
		for _, c := range bits {
			prefixLen = prefixLen*10 + int(c-'0')
		}
		raw := netip.MustParseAddr(addr).AsSlice()

		cidr := geoField(1, raw)
		cidr = append(cidr, 0x10) // поле 2, число
		cidr = append(cidr, geoVarintBytes(uint64(prefixLen))...)

		entry = append(entry, geoField(2, cidr)...)
	}
	return entry
}

// buildGeoList собирает файл базы из записей.
func buildGeoList(entries ...[]byte) []byte {
	var out []byte
	for _, e := range entries {
		out = append(out, geoField(1, e)...)
	}
	return out
}

func TestParseGeoIPList(t *testing.T) {
	data := buildGeoList(
		buildGeoEntry("RU", []string{"10.0.0.0/8", "192.168.1.0/24"}),
		buildGeoEntry("US", []string{"8.8.8.0/24"}),
		buildGeoEntry("PRIVATE", []string{"127.0.0.0/8"}),
	)
	g, err := parseGeoIPList(data)
	if err != nil {
		t.Fatalf("parseGeoIPList: %v", err)
	}
	cases := []struct {
		addr string
		want string
	}{
		{"10.1.2.3", "RU"},
		{"192.168.1.5", "RU"},
		{"8.8.8.8", "US"},
		{"127.0.0.1", "PRIVATE"},
		{"1.1.1.1", ""},
	}
	for _, c := range cases {
		if got := g.Lookup(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("Lookup(%s) = %q, want %q", c.addr, got, c.want)
		}
	}
	if !g.HasCode("RU") || !g.HasCode("us") {
		t.Error("HasCode: код RU не найден")
	}
	if g.HasCode("ZZ") {
		t.Error("HasCode: несуществующий код найден")
	}
}

func TestParseGeoIPListIPv6(t *testing.T) {
	data := buildGeoList(buildGeoEntry("RU", []string{"2001:db8::/32"}))
	g, err := parseGeoIPList(data)
	if err != nil {
		t.Fatalf("parseGeoIPList: %v", err)
	}
	if got := g.Lookup(netip.MustParseAddr("2001:db8::1")); got != "RU" {
		t.Errorf("Lookup(2001:db8::1) = %q, want RU", got)
	}
	if got := g.Lookup(netip.MustParseAddr("2001:db9::1")); got != "" {
		t.Errorf("Lookup(2001:db9::1) = %q, want empty", got)
	}
}

func TestParseGeoIPListBroken(t *testing.T) {
	if _, err := parseGeoIPList([]byte{0xff, 0xff, 0xff}); err == nil {
		t.Error("expected an error for a malformed file")
	}
}

func TestParseGeoCodes(t *testing.T) {
	codes, err := ParseGeoCodes("ru, KZ")
	if err != nil {
		t.Fatalf("ParseGeoCodes: %v", err)
	}
	if len(codes) != 2 || codes[0] != "RU" || codes[1] != "KZ" {
		t.Errorf("codes = %v, want [RU KZ]", codes)
	}
	if _, err := ParseGeoCodes(""); err == nil {
		t.Error("expected an error for an empty list")
	}
	if _, err := ParseGeoCodes("RU,"); err == nil {
		t.Error("expected an error for an empty element")
	}
}

func TestParseAddressGeo(t *testing.T) {
	addr, err := ParseAddress("RU,KZ")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if addr.Kind != KindGeo {
		t.Fatalf("Kind = %v, want KindGeo", addr.Kind)
	}
	if len(addr.GeoCodes) != 2 {
		t.Errorf("GeoCodes = %v, want two codes", addr.GeoCodes)
	}
	// Имя узла не должно приниматься за код страны.
	host, err := ParseAddress("example.com")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if host.Kind != KindHost {
		t.Errorf("Kind = %v, want KindHost", host.Kind)
	}
}

func TestMatchGeo(t *testing.T) {
	data := buildGeoList(
		buildGeoEntry("RU", []string{"10.0.0.0/8"}),
		buildGeoEntry("PRIVATE", []string{"127.0.0.0/8"}),
	)
	g, err := parseGeoIPList(data)
	if err != nil {
		t.Fatalf("parseGeoIPList: %v", err)
	}
	addr, err := ParseAddress("RU,PRIVATE")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if !addr.MatchGeo(netip.MustParseAddr("10.1.1.1"), "", g) {
		t.Error("адрес из сети RU не сопоставлен")
	}
	if !addr.MatchGeo(netip.MustParseAddr("127.0.0.1"), "", g) {
		t.Error("адрес из сети PRIVATE не сопоставлен")
	}
	if addr.MatchGeo(netip.MustParseAddr("8.8.8.8"), "", g) {
		t.Error("адрес вне базы сопоставлен")
	}
	// Без базы правило по стране не срабатывает.
	if addr.MatchGeo(netip.MustParseAddr("10.1.1.1"), "", nil) {
		t.Error("правило сопоставлено без базы")
	}
}

func TestGeoIPConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geoip.dat")
	data := buildGeoList(
		buildGeoEntry("RU", []string{"10.0.0.0/8"}),
		buildGeoEntry("PRIVATE", []string{"127.0.0.0/8"}),
	)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	text := "geoip_file: " + path + "\nclient_rules:\n  - action: pass\n    from: RU\n"
	cfg := parseString(t, text)
	if cfg.Geo == nil {
		t.Fatal("база не загружена")
	}
	if got := cfg.Geo.Lookup(netip.MustParseAddr("10.1.1.1")); got != "RU" {
		t.Errorf("Lookup = %q, want RU", got)
	}
	if len(cfg.ClientRules) != 1 || cfg.ClientRules[0].From.Kind != KindGeo {
		t.Errorf("правило разобрано неверно: %+v", cfg.ClientRules)
	}
}

func TestGeoIPConfigUnknownCode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geoip.dat")
	data := buildGeoList(buildGeoEntry("RU", []string{"10.0.0.0/8"}))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	text := "geoip_file: " + path + "\nclient_rules:\n  - action: pass\n    from: KZ\n"
	err := parseStringError(t, text)
	if !strings.Contains(err.Error(), "unknown country code") {
		t.Errorf("error = %q, want it to mention the unknown country code", err)
	}
}

func TestGeoIPConfigMissingFile(t *testing.T) {
	text := "geoip_file: /nonexistent/geoip.dat\nclient_rules:\n  - action: pass\n    from: RU\n"
	err := parseStringError(t, text)
	if !strings.Contains(err.Error(), "no such file") {
		t.Errorf("error = %q, want it to mention the missing file", err)
	}
}

func TestGeoIPConfigNoDatabase(t *testing.T) {
	// Правило со ссылкой на страну без базы отклоняется: иначе оно никогда
	// не срабатывало бы.
	err := parseStringError(t, "client_rules:\n  - action: pass\n    from: RU\n")
	if err == nil {
		t.Error("expected an error for a rule without a database")
	}
}

// TestGeoIPExample проверяет разбор базы, поставляемой с проектом.
//
// Тест пропускается, если файла нет: база хранится вне репозитория.
func TestGeoIPExample(t *testing.T) {
	if _, err := os.Stat(geoIPExample); err != nil {
		t.Skipf("база %s отсутствует", geoIPExample)
	}
	g, err := LoadGeoIP(geoIPExample)
	if err != nil {
		t.Fatalf("LoadGeoIP: %v", err)
	}
	if !g.HasCode("RU") {
		t.Errorf("коды базы: %v", g.Codes())
	}
	if got := g.Lookup(netip.MustParseAddr("127.0.0.1")); got != "PRIVATE" {
		t.Errorf("Lookup(127.0.0.1) = %q, want PRIVATE", got)
	}
}

// TestGeoLookupLongestPrefix проверяет, что при вложении сетей выбирается
// код самой длинной из них, независимо от порядка записей в файле.
func TestGeoLookupLongestPrefix(t *testing.T) {
	// Короткая сеть записана после длинной и наоборот.
	cases := [][]byte{
		buildGeoList(
			buildGeoEntry("WIDE", []string{"10.0.0.0/8"}),
			buildGeoEntry("NARROW", []string{"10.1.0.0/16"}),
		),
		buildGeoList(
			buildGeoEntry("NARROW", []string{"10.1.0.0/16"}),
			buildGeoEntry("WIDE", []string{"10.0.0.0/8"}),
		),
	}
	for _, data := range cases {
		g, err := parseGeoIPList(data)
		if err != nil {
			t.Fatalf("parseGeoIPList: %v", err)
		}
		if got := g.Lookup(netip.MustParseAddr("10.1.2.3")); got != "NARROW" {
			t.Errorf("Lookup(10.1.2.3) = %q, want NARROW", got)
		}
		if got := g.Lookup(netip.MustParseAddr("10.2.3.4")); got != "WIDE" {
			t.Errorf("Lookup(10.2.3.4) = %q, want WIDE", got)
		}
	}
}

// TestGeoLookupHostRoute проверяет сети с полной длиной префикса.
func TestGeoLookupHostRoute(t *testing.T) {
	data := buildGeoList(
		buildGeoEntry("WIDE", []string{"10.0.0.0/8"}),
		buildGeoEntry("HOST", []string{"10.1.2.3/32"}),
		buildGeoEntry("V6", []string{"2001:db8::1/128"}),
	)
	g, err := parseGeoIPList(data)
	if err != nil {
		t.Fatalf("parseGeoIPList: %v", err)
	}
	if got := g.Lookup(netip.MustParseAddr("10.1.2.3")); got != "HOST" {
		t.Errorf("Lookup(10.1.2.3) = %q, want HOST", got)
	}
	if got := g.Lookup(netip.MustParseAddr("10.1.2.4")); got != "WIDE" {
		t.Errorf("Lookup(10.1.2.4) = %q, want WIDE", got)
	}
	if got := g.Lookup(netip.MustParseAddr("2001:db8::1")); got != "V6" {
		t.Errorf("Lookup(2001:db8::1) = %q, want V6", got)
	}
}

// TestGeoLookupZeroPrefix проверяет сеть, покрывающую всё адресное
// пространство.
func TestGeoLookupZeroPrefix(t *testing.T) {
	data := buildGeoList(buildGeoEntry("ALL", []string{"0.0.0.0/0"}))
	g, err := parseGeoIPList(data)
	if err != nil {
		t.Fatalf("parseGeoIPList: %v", err)
	}
	if got := g.Lookup(netip.MustParseAddr("8.8.8.8")); got != "ALL" {
		t.Errorf("Lookup(8.8.8.8) = %q, want ALL", got)
	}
	// Сеть IPv4 не должна распространяться на адреса IPv6.
	if got := g.Lookup(netip.MustParseAddr("2001:db8::1")); got != "" {
		t.Errorf("Lookup(2001:db8::1) = %q, want empty", got)
	}
}

// BenchmarkGeoLookup измеряет поиск по базе, поставляемой с проектом.
func BenchmarkGeoLookup(b *testing.B) {
	path := "../../example/country-geoip.dat"
	if _, err := os.Stat(path); err != nil {
		path = geoIPExample
		if _, err := os.Stat(path); err != nil {
			b.Skip("база отсутствует")
		}
	}
	g, err := LoadGeoIP(path)
	if err != nil {
		b.Fatalf("LoadGeoIP: %v", err)
	}
	addrs := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("77.88.8.8"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("2a02:6b8::feed:0ff"),
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g.Lookup(addrs[i%len(addrs)])
	}
}
