package transport

import (
	"github.com/rcrowley/go-metrics"

	"github.com/tigrino/bok/internal/codec"
)

const nonceGaugeName = "bok.nonces"

// counters are kept in Nebula's metrics registry, whose statistics export them.
type counters struct {
	txMasked, txSealed, txDecoys   metrics.Counter
	rxUnmasked, rxOpened, rxDecoys metrics.Counter
	dropForeign, dropTime          metrics.Counter
	dropDestination, dropReplayed  metrics.Counter
	errorHeld                      metrics.Counter
	nonces                         metrics.Gauge

	byName map[string]metrics.Counter
}

func newCounters(registry metrics.Registry) *counters {
	c := &counters{
		nonces: metrics.GetOrRegisterGauge(nonceGaugeName, registry),
		byName: make(map[string]metrics.Counter),
	}
	for name, field := range map[string]*metrics.Counter{
		"bok.tx.masked":        &c.txMasked,
		"bok.tx.sealed":        &c.txSealed,
		"bok.tx.decoys":        &c.txDecoys,
		"bok.rx.unmasked":      &c.rxUnmasked,
		"bok.rx.opened":        &c.rxOpened,
		"bok.rx.decoys":        &c.rxDecoys,
		"bok.drop.foreign":     &c.dropForeign,
		"bok.drop.time":        &c.dropTime,
		"bok.drop.destination": &c.dropDestination,
		"bok.drop.replayed":    &c.dropReplayed,
		"bok.recv_error.held":  &c.errorHeld,
	} {
		*field = metrics.GetOrRegisterCounter(name, registry)
		c.byName[name] = *field
	}
	return c
}

// values returns everything except the counters of the keys.
func (c *counters) values() map[string]int64 {
	v := make(map[string]int64, len(c.byName)+1)
	for name, counter := range c.byName {
		v[name] = counter.Count()
	}
	v[nonceGaugeName] = c.nonces.Value()
	return v
}

// keyCounterName contains the fingerprint and not the position of the key, because the
// position changes during a rotation.
func keyCounterName(k *codec.Key) string { return "bok.key." + k.Fingerprint() + ".received" }
