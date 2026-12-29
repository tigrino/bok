// Package libbok is the library for apps without its C interface.
package libbok

type Library struct {
	BokVersion string
}

func (l *Library) Version() string                                         { panic("stub") }
func (l *Library) Check(config, keys, pki string) string                   { panic("stub") }
func (l *Library) Start(config, keys, pki string, tunFD, logFD int) string { panic("stub") }
func (l *Library) Wait() string                                            { panic("stub") }
func (l *Library) Stop()                                                   { panic("stub") }
func (l *Library) Rebind()                                                 { panic("stub") }
func (l *Library) Reload(config, keys, pki string) string                  { panic("stub") }
func (l *Library) Status() string                                          { panic("stub") }
func (l *Library) GenerateNetworkKey() string                              { panic("stub") }
func (l *Library) GenerateNodeKeys() string                                { panic("stub") }
