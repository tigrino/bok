package config

import (
	"github.com/tigrino/bok/internal/transport"
)

// Load reads the bok section and the key file. path is the value of -config.
// listenPort is Nebula's listen.port, 0 if it is dynamic or not set.
func Load(path string, listenPort int) (*transport.Settings, error) { panic("stub") }
