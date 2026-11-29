package config

import (
	"fmt"
	"strconv"
	"strings"
)

// PortOp — оператор сравнения для спецификаций портов.
type PortOp int

const (
	// OpAny — соответствует любому порту.
	OpAny PortOp = iota
	// OpEQ — соответствует ровно одному порту.
	OpEQ
	// OpNE — соответствует любому порту, кроме заданного.
	OpNE
	// OpGE — соответствует портам, большим или равным заданному.
	OpGE
	// OpLE — соответствует портам, меньшим или равным заданному.
	OpLE
	// OpGT — соответствует портам, большим заданного.
	OpGT
	// OpLT — соответствует портам, меньшим заданного.
	OpLT
	// OpRange — соответствует диапазону портов.
	OpRange
)

// PortSpec — разобранная спецификация портов.
type PortSpec struct {
	// Op — применяемое сравнение.
	Op PortOp
	// Port — порт, используемый в OpEQ, OpNE, OpGE, OpLE, OpGT и OpLT.
	Port uint16
	// Low и High задают границы диапазона для OpRange.
	Low  uint16
	High uint16
	// Text — исходная спецификация, используется при журналировании.
	Text string
}

// AnyPort — спецификация портов, соответствующая всем портам.
func AnyPort() PortSpec {
	return PortSpec{Op: OpAny, Text: "all"}
}

// Match сообщает, соответствует ли заданный порт спецификации.
func (p PortSpec) Match(port uint16) bool {
	switch p.Op {
	case OpAny:
		return true
	case OpEQ:
		return port == p.Port
	case OpNE:
		return port != p.Port
	case OpGE:
		return port >= p.Port
	case OpLE:
		return port <= p.Port
	case OpGT:
		return port > p.Port
	case OpLT:
		return port < p.Port
	case OpRange:
		return port >= p.Low && port <= p.High
	default:
		return false
	}
}

// String возвращает исходную спецификацию.
func (p PortSpec) String() string {
	if p.Text == "" {
		return "all"
	}
	return p.Text
}

// ParsePort разбирает спецификацию портов.
//
// Поддерживаются следующие формы:
//
//	all                  любой порт
//	80                   отдельный порт
//	=80, ==80            отдельный порт
//	!=80                 любой порт, кроме 80
//	>=80, <=80, >80, <80 сравнения
//	1-65535              диапазон
//	http, domain, ssh    имя службы из /etc/services
func ParsePort(spec string) (PortSpec, error) {
	text := strings.TrimSpace(spec)
	if text == "" {
		return AnyPort(), nil
	}
	if text == "all" {
		return AnyPort(), nil
	}

	// Оператор сравнения.
	for _, op := range []struct {
		token string
		op    PortOp
	}{
		{">=", OpGE},
		{"<=", OpLE},
		{"!=", OpNE},
		{">", OpGT},
		{"<", OpLT},
		{"==", OpEQ},
		{"=", OpEQ},
	} {
		if strings.HasPrefix(text, op.token) {
			port, err := parsePortNumber(strings.TrimSpace(text[len(op.token):]))
			if err != nil {
				return PortSpec{}, fmt.Errorf("invalid port %q: %w", text, err)
			}
			return PortSpec{Op: op.op, Port: port, Text: text}, nil
		}
	}

	// Диапазон: «низкая-высокая».
	if strings.Contains(text, "-") {
		if n, ok := lookupService(text); ok {
			return PortSpec{Op: OpEQ, Port: n, Text: text}, nil
		}
		parts := strings.SplitN(text, "-", 2)
		low, err := parsePortNumber(parts[0])
		if err != nil {
			return PortSpec{}, fmt.Errorf("invalid port range %q: %w", text, err)
		}
		high, err := parsePortNumber(parts[1])
		if err != nil {
			return PortSpec{}, fmt.Errorf("invalid port range %q: %w", text, err)
		}
		if low > high {
			low, high = high, low
		}
		return PortSpec{Op: OpRange, Low: low, High: high, Text: text}, nil
	}

	port, err := parsePortNumber(text)
	if err != nil {
		return PortSpec{}, fmt.Errorf("invalid port %q: %w", text, err)
	}
	return PortSpec{Op: OpEQ, Port: port, Text: text}, nil
}

// parsePortNumber разбирает номер порта или имя службы.
func parsePortNumber(text string) (uint16, error) {
	if text == "" {
		return 0, fmt.Errorf("empty port")
	}
	if n, err := strconv.ParseUint(text, 10, 16); err == nil {
		return uint16(n), nil
	}
	port, ok := lookupService(text)
	if !ok {
		return 0, fmt.Errorf("unknown port %q", text)
	}
	return port, nil
}
