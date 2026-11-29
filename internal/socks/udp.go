package socks

import (
	"encoding/binary"
	"net/netip"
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
	if len(buf) < 10 {
		return nil, malformedf("UDP request of %d bytes is too short", len(buf))
	}
	frag := buf[2]
	// Номер фрагмента занимает семь младших битов и лежит в пределах от 1
	// до 127; старший бит означает конец последовательности.
	if number := frag & 0x7f; number > UDPFragMax {
		return nil, malformedf("invalid fragment number %d in UDP request", number)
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
		nameLen := int(buf[4])
		if nameLen == 0 {
			return nil, malformedf("empty host name in UDP request")
		}
		if len(buf) < 10+nameLen {
			return nil, malformedf("UDP request is too short for a host name")
		}
		req.DstDomain = string(buf[5 : 5+nameLen])
		portOffset := 5 + nameLen
		req.Dst = netip.AddrPortFrom(netip.Addr{}, binary.BigEndian.Uint16(buf[portOffset:portOffset+2]))
		req.Data = buf[portOffset+2:]
	default:
		return nil, malformedf("unknown address type %d in UDP request", buf[3])
	}
	return req, nil
}

// BuildUDPRequest строит заголовок запроса UDP с последующей полезной
// нагрузкой.
//
// Возвращаемый срез выделяется заново.
func BuildUDPRequest(dst netip.AddrPort, payload []byte) []byte {
	// Адрес приводится к каноническому виду: IPv4-mapped адрес IPv6
	// сообщается клиенту как обычный IPv4-адрес.
	addr := dst.Addr().Unmap()
	switch {
	case addr.Is4():
		header := make([]byte, 10)
		v4 := addr.As4()
		copy(header[4:8], v4[:])
		binary.BigEndian.PutUint16(header[8:10], dst.Port())
		header[2] = UDPFrag
		header[3] = byte(AtypIPv4)
		return append(header, payload...)
	case addr.Is6():
		header := make([]byte, 22)
		v6 := addr.As16()
		copy(header[4:20], v6[:])
		binary.BigEndian.PutUint16(header[20:22], dst.Port())
		header[2] = UDPFrag
		header[3] = byte(AtypIPv6)
		return append(header, payload...)
	default:
		header := make([]byte, 10)
		header[2] = UDPFrag
		header[3] = byte(AtypIPv4)
		return append(header, payload...)
	}
}
