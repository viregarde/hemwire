//go:build !linux

package server

import (
	"net"

	"hemwire/internal/config"
)

// applyTCPFinWait ничего не делает: параметр timeouts.tcp_fin_wait
// опирается на sockopt TCP_LINGER2, который поддерживается только Linux.
func applyTCPFinWait(conn net.Conn, cfg *config.Config) {
}
