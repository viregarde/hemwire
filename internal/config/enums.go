package config

import (
	"fmt"
	"strconv"
	"strings"
)

// parseMethodList разбирает список названий методов аутентификации.
//
// Поддерживаются методы none и username.
func parseMethodList(value string) ([]string, error) {
	supported := map[string]bool{
		"none":     true,
		"username": true,
	}
	var out []string
	for _, field := range splitList(value) {
		name := strings.ToLower(field)
		if !supported[name] {
			return nil, fmt.Errorf("unsupported authentication method %q", field)
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no authentication method given")
	}
	return out, nil
}

// parseLogList разбирает список журналируемых событий.
func parseLogList(value string) ([]LogEvent, error) {
	events := map[string]LogEvent{
		"connect":     LogConnect,
		"disconnect":  LogDisconnect,
		"error":       LogError,
		"iooperation": LogIOop,
		"ioop":        LogIOop,
		"tcpinfo":     LogTCPInfo,
	}
	var out []LogEvent
	for _, field := range splitList(value) {
		event, ok := events[strings.ToLower(field)]
		if !ok {
			return nil, fmt.Errorf("unknown log event %q", field)
		}
		out = append(out, event)
	}
	return out, nil
}

// parsePortRange разбирает диапазон портов «низкая-высокая».
func parsePortRange(value string) (uint16, uint16, error) {
	parts := strings.SplitN(strings.TrimSpace(value), "-", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q", value)
	}
	low, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q", value)
	}
	high, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q", value)
	}
	return uint16(low), uint16(high), nil
}

// splitList разбивает значение по пробелам и запятым.
func splitList(value string) []string {
	var out []string
	for _, field := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '\n'
	}) {
		out = append(out, field)
	}
	return out
}
