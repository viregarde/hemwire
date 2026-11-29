package socks

import (
	"encoding/binary"
	"net/netip"

	"hemwire/internal/hostname"
)

const (
	// UDPFrag — поле фрагментации со значением ноль: датаграмма не
	// фрагментирована.
	UDPFrag = 0
	// UDPFragEOL — старший бит поля фрагментации: фрагмент завершает
	// последовательность.
	UDPFragEOL = 0x80
	// UDPFragMax — наибольший допустимый номер фрагмента в
	// последовательности.
	UDPFragMax = 127
)

// Fragment возвращает номер фрагмента и признак конца последовательности.
//
// Номер занимает семь младших битов поля, старший бит означает конец
// последовательности.
func (u *UDPRequest) Fragment() (number int, last bool) {
	return int(u.Frag & 0x7f), u.Frag&UDPFragEOL != 0
}

// UDPRequest — запрос UDP в соответствии с RFC 1928.
//
// Заголовок запроса UDP состоит из двух зарезервированных байт, поля
// фрагментации, типа адреса, адреса и порта назначения.
type UDPRequest struct {
	// Dst — назначение запроса.
	Dst netip.AddrPort
	// DstDomain — имя узла назначения, если запрос содержал его вместо
	// адреса.
	DstDomain string
	// Frag — номер фрагмента в последовательности. Значение UDPFragEOL в
	// старшем бите означает, что фрагмент завершает последовательность.
	Frag byte
	// Data — полезная нагрузка запроса.
	Data []byte
}

// Host возвращает имя узла назначения.
func (u *UDPRequest) Host() string {
	if u.DstDomain != "" {
		return u.DstDomain
	}
	return u.Dst.Addr().String()
}

// ParseUDPRequest разбирает запрос UDP.
//
// Возвращаемый запрос указывает внутрь buf и остаётся действительным, пока
// buf не изменяется.
func ParseUDPRequest(buf []byte) (*UDPRequest, error) {
	if len(buf) < 4 {
		return nil, malformedf("UDP request of %d bytes is too short", len(buf))
	}
	frag := buf[2]
	// Номер фрагмента занимает семь младших битов и лежит в пределах от 1
	// до 127; старший бит означает конец последовательности.
	if buf[0] != 0 || buf[1] != 0 {
		return nil, malformedf("invalid reserved bytes in UDP request")
	}
	if frag == UDPFragEOL {
		return nil, malformedf("final UDP fragment has zero sequence number")
	}

	req := &UDPRequest{Frag: frag}
	switch AddressType(buf[3]) {
	case AtypIPv4:
		if len(buf) < 10 {
			return nil, malformedf("UDP request is too short for an IPv4 address")
		}
		addr, _ := netip.AddrFromSlice(buf[4:8])
		req.Dst = netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(buf[8:10]))
		req.Data = buf[10:]
	case AtypIPv6:
		if len(buf) < 22 {
			return nil, malformedf("UDP request is too short for an IPv6 address")
		}
		addr, _ := netip.AddrFromSlice(buf[4:20])
		// IPv4-mapped адрес обозначает то же назначение, что и IPv4-адрес.
		// Канонический вид нужен и для проверок доступа, и для ключа
		// сокета назначения.
		req.Dst = netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(buf[20:22]))
		req.Data = buf[22:]
	case AtypDomain:
		if len(buf) < 5 {
			return nil, malformedf("missing UDP domain length")
		}
		nameLen := int(buf[4])
		if nameLen == 0 {
			return nil, malformedf("empty host name in UDP request")
		}
		if len(buf) < 7+nameLen {
			return nil, malformedf("UDP request is too short for a host name")
		}
		name, err := hostname.Canonical(string(buf[5 : 5+nameLen]))
		if err != nil {
			return nil, malformedf("invalid host name in UDP request")
		}
		req.DstDomain = name
		portOffset := 5 + nameLen
		req.Dst = netip.AddrPortFrom(netip.Addr{}, binary.BigEndian.Uint16(buf[portOffset:portOffset+2]))
		req.Data = buf[portOffset+2:]
	default:
		return nil, malformedf("unknown address type %d in UDP request", buf[3])
	}
	return req, nil
}

// UDPHeaderLen возвращает размер заголовка UDP-запроса для адреса
// назначения. Полезная нагрузка ответа располагается сразу за заголовком.
func UDPHeaderLen(dst netip.AddrPort) int {
	if dst.Addr().Unmap().Is6() {
		return 22
	}
	return 10
}

// PutUDPHeader записывает заголовок UDP-запроса в начало buf и возвращает
// его размер. Буфер должен вмещать заголовок; полезная нагрузка вызывающего
// кода располагается сразу за ним, без копирования.
func PutUDPHeader(buf []byte, dst netip.AddrPort) int {
	// Адрес приводится к каноническому виду: IPv4-mapped адрес IPv6
	// сообщается клиенту как обычный IPv4-адрес.
	addr := dst.Addr().Unmap()
	buf[0], buf[1], buf[2] = 0, 0, UDPFrag
	if addr.Is6() {
		buf[3] = byte(AtypIPv6)
		v6 := addr.As16()
		copy(buf[4:20], v6[:])
		binary.BigEndian.PutUint16(buf[20:22], dst.Port())
		return 22
	}
	buf[3] = byte(AtypIPv4)
	if addr.Is4() {
		v4 := addr.As4()
		copy(buf[4:8], v4[:])
	} else {
		clear(buf[4:8])
	}
	binary.BigEndian.PutUint16(buf[8:10], dst.Port())
	return 10
}

// BuildUDPRequest строит заголовок запроса UDP с последующей полезной
// нагрузкой.
//
// Возвращаемый срез выделяется заново.
func BuildUDPRequest(dst netip.AddrPort, payload []byte) []byte {
	size := UDPHeaderLen(dst)
	buf := make([]byte, size, size+len(payload))
	PutUDPHeader(buf, dst)
	return append(buf, payload...)
}
