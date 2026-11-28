package server

import (
	"hemwire/internal/config"
)

// configListenFrom переводит адреса прослушивания конфигурации.
func configListenFrom(cfg *config.Config) []configListen {
	out := make([]configListen, 0, len(cfg.Listen))
	for _, la := range cfg.Listen {
		out = append(out, configListen{
			Address:  la.Address,
			Port:     la.Port,
			Protocol: la.Protocol,
		})
	}
	return out
}
