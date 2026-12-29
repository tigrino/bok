package config

import (
	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
)

func ParseSection(text []byte, listenPort int) (*transport.Settings, error) { panic("stub") }
func ParseKeys(text []byte) ([]*codec.Key, error)                           { panic("stub") }
func Clean(text []byte) []byte                                              { panic("stub") }
