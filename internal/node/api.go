// Package node starts, reloads and stops a node. The program bok and the library use it.
package node

import (
	"log/slog"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/tigrino/bok/internal/transport"
)

type Options struct {
	Config  *config.C
	Log     *slog.Logger
	Metrics metrics.Registry
	Version string
	Device  overlay.DeviceFactory
	Load    func(c *config.C) (*transport.Settings, error)
	Prepare func(c *config.C)
}

type Node struct{}

type Status struct {
	Version string `json:"version"`
	transport.Status
}

func New(o Options) (*Node, error)                         { panic("stub") }
func (n *Node) Create(test bool) error                     { panic("stub") }
func (n *Node) Start() error                               { panic("stub") }
func (n *Node) Control() *nebula.Control                   { panic("stub") }
func (n *Node) Status() Status                             { panic("stub") }
func Version(bok string) string                            { panic("stub") }
func NebulaVersion() string                                { panic("stub") }
func CheckValues(c *config.C) error                        { panic("stub") }
func Warnings(c *config.C, s *transport.Settings) []string { panic("stub") }
func SetOption(c *config.C, option string, value any)      { panic("stub") }
func ListenPort(c *config.C) int                           { panic("stub") }
