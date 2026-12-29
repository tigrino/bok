package transport

import "net/netip"

// KeyStatus describes one network key. Received counts the datagrams accepted with it.
type KeyStatus struct {
	Fingerprint string `json:"fingerprint"`
	Sending     bool   `json:"sending"`
	Received    int64  `json:"received"`
}

// AddrStatus describes one entry of the public addresses in canonical form, with the
// port of the socket if the entry has none.
type AddrStatus struct {
	Addr     netip.AddrPort `json:"addr"`
	Routable bool           `json:"routable"`
}

// Status is a snapshot for the operator. It contains no secrets.
type Status struct {
	Keys        []KeyStatus      `json:"keys"`
	PublicAddrs []AddrStatus     `json:"public_addrs"`
	Counters    map[string]int64 `json:"counters"`
}

// Status returns the keys and addresses in use and all counters.
func (t *Transport) Status() Status {
	st := t.active.Load()
	s := Status{
		Keys:        make([]KeyStatus, len(st.received)),
		PublicAddrs: append([]AddrStatus{}, st.public...), // never nil, for JSON
		Counters:    t.counters.values(),
	}
	for i, k := range st.settings.Keys {
		s.Keys[i] = KeyStatus{
			Fingerprint: k.Fingerprint(),
			Sending:     i == 0,
			Received:    st.received[i].Count(),
		}
	}
	return s
}
