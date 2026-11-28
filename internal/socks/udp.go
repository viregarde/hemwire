package socks

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// UDPFrag — поле фрагментации в заголовке запроса UDP. Поддерживаются
// только фрагменты со значением ноль, как того требует RFC 1928.
const UDPFrag = 0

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
	if buf[2] != UDPFrag {
		return nil, fmt.Errorf("UDP fragmentation is not supported")
	}

	req := &UDPRequest{}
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
		req.Dst = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(buf[20:22]))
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
	addr := dst.Addr()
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
