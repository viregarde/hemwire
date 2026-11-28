package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// GeoIP — база соответствия адресов странам и категориям.
//
// База читается из файла в формате GeoIPList: список записей, каждая из
// которых содержит код («RU», «PRIVATE», «GOOGLE») и сети в нотации CIDR.
// Сети хранятся в двоичном дереве по битам адреса, поэтому поиск занимает
// не более 32 шагов для IPv4 и 128 для IPv6 независимо от размера базы.
// Из подошедших сетей выбирается самая длинная.
type GeoIP struct {
	// root4 и root6 — деревья сетей IPv4 и IPv6.
	root4 geoNode
	root6 geoNode
	// codes — коды, присутствующие в базе.
	codes map[string]bool
}

// geoNode — узел двоичного дерева сетей.
//
// Узел соответствует одному биту адреса. Дочерние узлы выбираются по
// значению бита: нулевому или единичному. Код заполнен у узла, в котором
// заканчивается сеть базы.
type geoNode struct {
	// zero и one — переходы по нулевому и единичному биту адреса.
	zero *geoNode
	one  *geoNode
	// code — код сети, заканчивающейся в этом узле.
	code string
}

// LoadGeoIP читает базу GeoIP из файла.
func LoadGeoIP(path string) (*GeoIP, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	list, err := parseGeoIPList(data)
	if err != nil {
		return nil, fmt.Errorf("geoip %s: %w", path, err)
	}
	return list, nil
}

// HasCode сообщает, присутствует ли код в базе.
func (g *GeoIP) HasCode(code string) bool {
	return g != nil && g.codes[strings.ToUpper(code)]
}

// Codes возвращает отсортированный список кодов базы.
func (g *GeoIP) Codes() []string {
	if g == nil {
		return nil
	}
	out := make([]string, 0, len(g.codes))
	for code := range g.codes {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// Lookup возвращает код страны или категории для адреса.
//
// Если адрес входит в несколько сетей базы, возвращается код самой
// длинной из них. Если адрес не входит ни в одну сеть, возвращается
// пустая строка.
func (g *GeoIP) Lookup(addr netip.Addr) string {
	if g == nil || !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	root := &g.root6
	if addr.Is4() {
		root = &g.root4
	}
	bits := addr.As16()
	if addr.Is4() {
		v4 := addr.As4()
		bits = [16]byte{}
		copy(bits[:4], v4[:])
	}
	return root.lookup(bits, addr.BitLen())
}

// lookup спускается по дереву вдоль битов адреса и возвращает код самой
// длинной подошедшей сети.
func (n *geoNode) lookup(bits [16]byte, length int) string {
	code := n.code
	for i := 0; i < length; i++ {
		var next *geoNode
		if bits[i/8]&(0x80>>(i%8)) != 0 {
			next = n.one
		} else {
			next = n.zero
		}
		if next == nil {
			return code
		}
		n = next
		if n.code != "" {
			code = n.code
		}
	}
	return code
}

// insert добавляет сеть в дерево.
func (n *geoNode) insert(prefix netip.Prefix, code string) {
	addr := prefix.Addr()
	bits := addr.As16()
	if addr.Is4() {
		v4 := addr.As4()
		bits = [16]byte{}
		copy(bits[:4], v4[:])
	}
	for i := 0; i < prefix.Bits(); i++ {
		var next **geoNode
		if bits[i/8]&(0x80>>(i%8)) != 0 {
			next = &n.one
		} else {
			next = &n.zero
		}
		if *next == nil {
			*next = &geoNode{}
		}
		n = *next
	}
	n.code = code
}

// parseGeoIPList разбирает файл в формате GeoIPList.
//
// Файл содержит повторное поле 1 (GeoIP); каждая запись содержит поле 1
// (код, строка) и повторное поле 2 (CIDR); CIDR содержит поле 1 (адрес,
// байты) и поле 2 (длина префикса, число). Разбор выполняется вручную,
// чтобы не добавлять зависимость от библиотеки protobuf.
func parseGeoIPList(data []byte) (*GeoIP, error) {
	g := &GeoIP{codes: make(map[string]bool)}
	for len(data) > 0 {
		field, wire, rest, err := geoTag(data)
		if err != nil {
			return nil, err
		}
		data = rest
		if field != 1 || wire != 2 {
			data, err = geoSkip(data, wire)
			if err != nil {
				return nil, err
			}
			continue
		}
		entry, rest, err := geoBytes(data)
		if err != nil {
			return nil, err
		}
		data = rest
		if err := g.parseEntry(entry); err != nil {
			return nil, err
		}
	}
	if len(g.codes) == 0 {
		return nil, fmt.Errorf("no entries")
	}
	return g, nil
}

// parseEntry разбирает одну запись базы: код и список сетей.
func (g *GeoIP) parseEntry(data []byte) error {
	var code string
	var prefixes []netip.Prefix
	for len(data) > 0 {
		field, wire, rest, err := geoTag(data)
		if err != nil {
			return err
		}
		data = rest
		switch {
		case field == 1 && wire == 2:
			value, rest, err := geoBytes(data)
			if err != nil {
				return err
			}
			data = rest
			code = strings.ToUpper(string(value))
		case field == 2 && wire == 2:
			value, rest, err := geoBytes(data)
			if err != nil {
				return err
			}
			data = rest
			prefix, err := parseGeoCIDR(value)
			if err != nil {
				return err
			}
			prefixes = append(prefixes, prefix)
		default:
			data, err = geoSkip(data, wire)
			if err != nil {
				return err
			}
		}
	}
	if code == "" {
		return fmt.Errorf("entry without a country code")
	}
	g.codes[code] = true
	for _, p := range prefixes {
		if p.Addr().Is4() {
			g.root4.insert(p, code)
		} else {
			g.root6.insert(p, code)
		}
	}
	return nil
}

// parseGeoCIDR разбирает сообщение CIDR: адрес и длину префикса.
func parseGeoCIDR(data []byte) (netip.Prefix, error) {
	var ip []byte
	bits := -1
	for len(data) > 0 {
		field, wire, rest, err := geoTag(data)
		if err != nil {
			return netip.Prefix{}, err
		}
		data = rest
		switch {
		case field == 1 && wire == 2:
			value, rest, err := geoBytes(data)
			if err != nil {
				return netip.Prefix{}, err
			}
			data = rest
			ip = value
		case field == 2 && wire == 0:
			value, rest, err := geoVarint(data)
			if err != nil {
				return netip.Prefix{}, err
			}
			data = rest
			bits = int(value)
		default:
			data, err = geoSkip(data, wire)
			if err != nil {
				return netip.Prefix{}, err
			}
		}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("invalid address of %d bytes", len(ip))
	}
	addr = addr.Unmap()
	if bits < 0 {
		bits = addr.BitLen()
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid prefix length %d", bits)
	}
	return prefix.Masked(), nil
}

// geoTag читает заголовок поля protobuf: номер поля и тип передачи.
func geoTag(data []byte) (field int, wire int, rest []byte, err error) {
	v, rest, err := geoVarint(data)
	if err != nil {
		return 0, 0, nil, err
	}
	return int(v >> 3), int(v & 7), rest, nil
}

// geoVarint читает число переменной длины.
func geoVarint(data []byte) (uint64, []byte, error) {
	var v uint64
	for i := 0; i < len(data) && i < 10; i++ {
		b := data[i]
		v |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return v, data[i+1:], nil
		}
	}
	return 0, nil, fmt.Errorf("invalid varint")
}

// geoBytes читает поле с префиксом длины.
func geoBytes(data []byte) ([]byte, []byte, error) {
	length, rest, err := geoVarint(data)
	if err != nil {
		return nil, nil, err
	}
	if length > uint64(len(rest)) {
		return nil, nil, fmt.Errorf("field of %d bytes exceeds the message", length)
	}
	return rest[:length], rest[length:], nil
}

// geoSkip пропускает поле неизвестного номера.
func geoSkip(data []byte, wire int) ([]byte, error) {
	switch wire {
	case 0:
		_, rest, err := geoVarint(data)
		return rest, err
	case 1:
		if len(data) < 8 {
			return nil, fmt.Errorf("truncated fixed64 field")
		}
		return data[8:], nil
	case 2:
		_, rest, err := geoBytes(data)
		return rest, err
	case 5:
		if len(data) < 4 {
			return nil, fmt.Errorf("truncated fixed32 field")
		}
		return data[4:], nil
	default:
		return nil, fmt.Errorf("unsupported wire type %d", wire)
	}
}

// loadGeoIP загружает базу GeoIP, если её используют правила.
//
// Путь к базе задаётся параметром geoip_file. Если параметр не задан,
// база ищется в файле geoip.dat рядом с файлом конфигурации. Правила со
// ссылкой на коды стран без базы отклоняются: иначе такие правила никогда
// не сработали бы и молча разрешали бы всё.
func (c *Config) loadGeoIP(configPath string) error {
	needed := false
	for _, rule := range c.ClientRules {
		if rule.From.Kind == KindGeo || rule.To.Kind == KindGeo {
			needed = true
			break
		}
	}
	if !needed {
		for _, rule := range c.SocksRules {
			if rule.From.Kind == KindGeo || rule.To.Kind == KindGeo {
				needed = true
				break
			}
		}
	}
	if !needed {
		return nil
	}

	path := c.GeoIPFile
	if path == "" {
		path = "geoip.dat"
		if configPath != "" {
			path = filepath.Join(filepath.Dir(configPath), path)
		}
	}
	geo, err := LoadGeoIP(path)
	if err != nil {
		return err
	}
	c.Geo = geo

	// Коды проверяются по базе: опечатка в коде страны иначе привела бы к
	// правилу, которое никогда не срабатывает.
	for _, rule := range c.ClientRules {
		if err := rule.validateGeo(geo); err != nil {
			return fmt.Errorf("line %d: %w", rule.Line, err)
		}
	}
	for _, rule := range c.SocksRules {
		if err := rule.validateGeo(geo); err != nil {
			return fmt.Errorf("line %d: %w", rule.Line, err)
		}
	}
	return nil
}

// validateGeo проверяет, что коды стран правила есть в базе.
func (r *Rule) validateGeo(geo *GeoIP) error {
	for _, addr := range []Address{r.From, r.To} {
		if addr.Kind != KindGeo {
			continue
		}
		for _, code := range addr.GeoCodes {
			if !geo.HasCode(code) {
				return fmt.Errorf("unknown country code %q", code)
			}
		}
	}
	return nil
}
