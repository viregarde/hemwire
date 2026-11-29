package config

import (
	"fmt"
	"net/netip"
	"strings"

	"hemwire/internal/hostname"
)

// AddressKind классифицирует назначение спецификации адреса.
type AddressKind int

const (
	// KindAny — соответствует любому адресу.
	KindAny AddressKind = iota
	// KindIP — соответствует конкретному IP-адресу.
	KindIP
	// KindNetwork — соответствует сети в нотации CIDR.
	KindNetwork
	// KindDomain — соответствует домену и всем его поддоменам.
	KindDomain
	// KindHost — соответствует одному имени узла.
	KindHost
	// KindGeo — соответствует кодам стран или категорий из базы GeoIP.
	KindGeo
)

// Address — разобранная спецификация адреса из правила.
//
// Один и тот же тип используется для полей «from:» и «to:». Смысл адреса
// различается для клиентских правил (адрес, на котором сервер принимает
// соединения) и правил socks (назначение запроса).
type Address struct {
	// Kind — вид адреса.
	Kind AddressKind
	// Addr заполняется для KindIP.
	Addr netip.Addr
	// Prefix заполняется для KindNetwork.
	Prefix netip.Prefix
	// Name заполняется для KindDomain и KindHost.
	Name string
	// GeoCodes заполняется для KindGeo: коды стран или категорий.
	GeoCodes []string
	// Text — исходная спецификация, используется при журналировании.
	Text string
}

// AnyAddress — спецификация адреса, соответствующая всему.
func AnyAddress() Address {
	return Address{Kind: KindAny, Text: "0.0.0.0/0"}
}

// ParseAddress разбирает спецификацию адреса.
//
// Поддерживаются следующие формы:
//
//	0/0, 0.0.0.0/0      любой адрес (IPv4 и IPv6)
//	192.168.0.1         отдельный адрес IPv4
//	192.168.0.0/24      сеть IPv4
//	[::1]               отдельный адрес IPv6
//	[2001:db8::]/32     сеть IPv6
//	.example.com        домен и все его поддомены
//	example.com         отдельное имя узла
//
// Имена интерфейсов разрешает вызывающий код, имеющий доступ к сетевым
// интерфейсам узла.
func ParseAddress(spec string) (Address, error) {
	text := strings.TrimSpace(spec)
	if text == "" {
		return Address{}, fmt.Errorf("empty address")
	}

	// «0/0» — каноническая запись для «любого адреса».
	if text == "0/0" {
		return Address{Kind: KindAny, Text: text}, nil
	}

	// Начальная точка обозначает домен и все его поддомены.
	if strings.HasPrefix(text, ".") {
		name, err := hostname.Canonical(text[1:])
		if err != nil {
			return Address{}, err
		}
		return Address{Kind: KindDomain, Name: name, Text: text}, nil
	}

	// Сеть в нотации CIDR.
	if strings.Contains(text, "/") {
		network := text
		if addr, bits, ok := strings.Cut(text, "]/"); ok && strings.HasPrefix(addr, "[") {
			network = addr[1:] + "/" + bits
		}
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return Address{}, fmt.Errorf("invalid network %q: %w", text, err)
		}
		prefix, err = canonicalPrefix(prefix)
		if err != nil {
			return Address{}, fmt.Errorf("invalid network %q: %w", text, err)
		}
		prefix = prefix.Masked()
		// Префикс, покрывающий всё, равнозначен сокращению «0/0» и
		// соответствует обоим семействам адресов.
		if prefix.Bits() == 0 {
			return Address{Kind: KindAny, Text: text}, nil
		}
		return Address{Kind: KindNetwork, Prefix: prefix, Text: text}, nil
	}

	// Отдельный IP-адрес. Адрес может быть записан в квадратных
	// скобках, как в паре «узел и порт».
	if addr, err := netip.ParseAddr(strings.Trim(text, "[]")); err == nil {
		return Address{Kind: KindIP, Addr: addr.Unmap(), Text: text}, nil
	}

	// Список кодов стран: «RU» или «RU,KZ».
	if codes, err := ParseGeoCodes(text); err == nil && (strings.Contains(text, ",") || len(text) == 2 || text == strings.ToUpper(text)) {
		return Address{Kind: KindGeo, GeoCodes: codes, Text: text}, nil
	}

	// Всё остальное считается именем узла. Имя, похожее на IP-адрес, но
	// не разбирающееся, отклоняется, поскольку это почти наверняка
	// опечатка.
	if looksLikeIP(text) {
		return Address{}, fmt.Errorf("invalid IP address %q", text)
	}

	name, err := hostname.Canonical(text)
	if err != nil {
		return Address{}, err
	}
	return Address{Kind: KindHost, Name: name, Text: text}, nil
}

// ParseGeoCodes разбирает список кодов стран или категорий.
//
// Коды записываются через запятую: «RU», «RU,KZ». Регистр не имеет
// значения: коды приводятся к верхнему регистру.
func ParseGeoCodes(spec string) ([]string, error) {
	var out []string
	for _, field := range strings.Split(spec, ",") {
		code := strings.ToUpper(strings.TrimSpace(field))
		if code == "" {
			return nil, fmt.Errorf("empty country code")
		}
		if !isGeoCode(code) {
			return nil, fmt.Errorf("invalid country code %q", field)
		}
		out = append(out, code)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no country codes given")
	}
	return out, nil
}

// isGeoCode сообщает, похож ли код на код страны или категории.
//
// Код страны состоит из двух заглавных букв, например «RU». Категории базы
// записываются прописными буквами, через дефис или подчёркивание:
// «PRIVATE», «RU-BLOCKED». Строчные буквы не допускаются: имена узлов
// записываются строчными и должны разбираться как имена.
func isGeoCode(code string) bool {
	if len(code) < 2 {
		return false
	}
	hasLetter := false
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasLetter = true
		case c >= '0' && c <= '9':
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return hasLetter
}

// looksLikeIP сообщает, подразумевается ли под текстом IP-адрес.
func looksLikeIP(text string) bool {
	for _, r := range text {
		switch {
		case r >= '0' && r <= '9':
		case r == '.':
		case r == ':':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		case r == '%':
		default:
			return false
		}
	}
	return strings.ContainsAny(text, ".:")
}

// canonicalPrefix приводит сеть к каноническому виду.
//
// Сеть IPv4-mapped адресов IPv6 приводится к сети IPv4, если она покрывает
// только адреса IPv4: сетевой стек устанавливает соединение с IPv4-адресом,
// поэтому и правило должно проверять тот же адрес.
//
// Сеть, покрывающая одновременно адреса IPv4 и настоящие адреса IPv6,
// неоднозначна и отклоняется: молча трактовать её как одну из двух сетей
// означало бы изменить смысл правила.
func canonicalPrefix(prefix netip.Prefix) (netip.Prefix, error) {
	addr := prefix.Addr()
	if !addr.Is4In6() {
		return prefix, nil
	}
	// Префиксы короче 96 бит покрывают и настоящие адреса IPv6.
	if prefix.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("the network covers both IPv4 and IPv6 addresses")
	}
	// Адрес IPv4 занимает последние 32 бита, поэтому длина префикса
	// уменьшается на 96 бит.
	return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96), nil
}

// Match сообщает, соответствует ли адрес заданному назначению.
//
// Назначение — это IP-адрес либо имя узла, если запрос содержал доменное
// имя.
func (a Address) Match(addr netip.Addr, host string) bool {
	// Адрес приводится к каноническому виду: IPv4-mapped адрес IPv6 и
	// обычный IPv4-адрес обозначают одно и то же назначение.
	addr = addr.Unmap()
	switch a.Kind {
	case KindAny:
		return true
	case KindIP:
		return addr == a.Addr
	case KindNetwork:
		if !addr.IsValid() {
			return false
		}
		if a.Prefix.Addr().Is4() != addr.Is4() {
			return false
		}
		return a.Prefix.Contains(addr)
	case KindDomain:
		if host == "" {
			return false
		}
		host = strings.ToLower(host)
		return host == a.Name || strings.HasSuffix(host, "."+a.Name)
	case KindHost:
		if host == "" {
			return false
		}
		return strings.ToLower(host) == a.Name
	default:
		return false
	}
}

// MatchGeo сообщает, соответствует ли адрес кодам стран правила.
//
// Для остальных видов адреса результат совпадает с Match: сравнение с
// базой GeoIP выполняется только для KindGeo.
func (a Address) MatchGeo(addr netip.Addr, host string, geo *GeoIP) bool {
	if a.Kind != KindGeo {
		return a.Match(addr, host)
	}
	if geo == nil {
		return false
	}
	code := geo.Lookup(addr)
	if code == "" {
		return false
	}
	for _, c := range a.GeoCodes {
		if c == code {
			return true
		}
	}
	return false
}

// String возвращает исходную спецификацию.
func (a Address) String() string {
	if a.Text == "" {
		return "?"
	}
	return a.Text
}
