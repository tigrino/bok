# Bok implementation design

Author: Albert 'Tigr' Zenkoff
Status: Reviewed
Date: 2026-12-29

This document fixes the implementation details that [ARCHITECTURE.md](ARCHITECTURE.md)
leaves open. ARCHITECTURE.md is the source of truth for behaviour and reasons. "A 5.6"
means its section 5.6. Differences and additions are listed in section 9.

Nebula facts were checked in the source of v1.12.0. Section 11 lists the experiments.

## 1. Packages

### 1.1 Layout and dependencies

```
cmd/bok/main.go            command line, startup, reload
cmd/bok/ctl.go             "bok ctl", default control socket
cmd/bok/status.go          the bok-status command, warnings
cmd/bok/defaults_*.go      default paths per platform
cmd/bok/notify_linux.go    systemd notification, notify_other.go is empty
internal/codec/            wire formats and keys
internal/transport/        socket wrapper and everything with state
internal/config/           the bok section and the key file
```

| Package | Imports from this project | Imports from Nebula |
|---|---|---|
| `codec` | none | none |
| `transport` | `codec` | `udp`, `config`, `logging`, `ratelimit` |
| `config` | `codec`, `transport` (only the type `Settings`) | none |
| `cmd/bok` | `codec`, `config`, `transport` | `nebula`, `udp`, `config`, `localapi`, `commands`, `logging`, `util` |

Third-party packages: `codec` uses `golang.org/x/crypto/chacha20poly1305`, `config` uses
`go.yaml.in/yaml/v3`, `transport` uses `github.com/rcrowley/go-metrics`. All are already
part of Nebula's build, at the versions in `go.mod`.

Work is split into three parts: `codec`, `transport`, and the program, which consists of
`config` and `cmd/bok`. The signatures in sections 1.2 to 1.4 are fixed. Unexported names
in this document are suggestions. No other identifier is exported.

All packages listed here are already in `vendor/`. `make` renews it when an import of a
new package appears.

### 1.2 codec

```go
package codec

const (
	KeyLen    = 32    // bytes of a network key
	NonceLen  = 24
	Overhead  = 52    // nonce 24 + envelope 12 + tag 16
	HeaderLen = 16    // Nebula header
	MaxPacket = 65455 // largest packet that Seal accepts: 65507 - Overhead
)

type Kind byte

const (
	KindPacket Kind = 1
	KindDecoy  Kind = 2
)

// Envelope is the content of a sealed datagram.
type Envelope struct {
	Kind   Kind
	Time   uint32 // Unix time in seconds
	Dest   uint32 // DestHash of the address the datagram is sent to
	Packet []byte // Nebula packet, empty for decoys
}

type Key struct{ /* unexported */ }

var (
	ErrKeyFormat = errors.New("not a bok1 key")
	ErrTooLarge  = errors.New("packet too large to seal")
)

func EncodeKey(secret [KeyLen]byte) string
func DecodeKey(text string) (secret [KeyLen]byte, err error)
func Derive(secret [KeyLen]byte) (*Key, error)

func (k *Key) Fingerprint() string
func (k Key) Format(f fmt.State, verb rune)
func (k *Key) Mask(packet []byte) bool
func (k *Key) Unmask(datagram []byte) bool
func (k *Key) Seal(dst []byte, nonce [NonceLen]byte, e Envelope, padding int) ([]byte, error)
func (k *Key) Open(dst, datagram []byte) (Envelope, bool)

func MaxPadding(packetLen, maxDatagram, paddingMax int) int
func CanonicalAddr(a netip.Addr) netip.Addr
func DestHash(ap netip.AddrPort) uint32
```

| Function | Contract |
|---|---|
| `Key` | Immutable after `Derive`. All methods may be called concurrently. Its fields are not exported. It has a `Format` method that writes the fingerprint for every verb of package `fmt`, because `%s` would otherwise print key material. `fmt` ignores methods of values in unexported fields, so the ciphers are kept behind a function value, which `fmt` cannot look into |
| `Derive` | Fails only if the Go runtime refuses an algorithm, for example in FIPS mode |
| `Mask` | If `packet` is tunnel data (section 2.3), changes it in place and returns true. Otherwise returns false and leaves it untouched. No allocation |
| `Unmask` | If `datagram` is a valid masked datagram for this key, restores it in place and returns true. Otherwise returns false and the content is as before. No allocation |
| `Seal` | Appends the datagram to `dst[:0]` and returns it. Reuses `dst` if its capacity is at least `Overhead+len(e.Packet)+padding`, otherwise allocates. `dst` and `e.Packet` must not overlap. `e.Packet` is only read and not kept. `ErrTooLarge` if the packet is longer than `MaxPacket` or the datagram would be longer than 65507. A negative `padding` counts as 0 |
| `Open` | Writes the plaintext to `dst[:0]`. A capacity of `len(datagram)-40` is enough, with less it allocates. `dst` must not overlap `datagram`, which is never changed. `Envelope.Packet` points into the plaintext, and its capacity equals its length. On failure the content of `dst` up to its capacity is undefined |
| `DecodeKey` | Only returns `ErrKeyFormat`. The error never contains the input |

`Seal` takes the nonce as a parameter, so tests can compute fixed results. The only
caller in the product is `transport`, which creates each nonce randomly.

### 1.3 transport

```go
package transport

type Junk struct{ CountMin, CountMax, SizeMin, SizeMax int }

// Settings are valid if they come from package config. They must not be changed
// after they were passed to New or Apply.
type Settings struct {
	Keys         []*codec.Key     // 1 to 4, the first one is used for sending
	PublicAddrs  []netip.AddrPort // port 0 means the port of the socket
	MaxDatagram  int
	PaddingMax   int
	Junk         Junk
}

type Clock interface {
	Now() time.Time        // wall clock only, no monotonic reading: time.Now().Round(0)
	Uptime() time.Duration // monotonic, since an arbitrary fixed point before New
}

type Random interface {
	Nonce() [codec.NonceLen]byte
	IntN(n int) int // evenly distributed in [0, n), n > 0
}

func SystemClock() Clock   // Uptime starts at 0 with this call
func SystemRandom() Random // crypto/rand for nonces, math/rand/v2 for IntN

type Deps struct {
	Log     *slog.Logger
	Metrics metrics.Registry
	Clock   Clock
	Random  Random
}

type Transport struct{ /* unexported */ }

func New(s *Settings, d Deps) *Transport
func (t *Transport) Wrap(u udp.Conn) udp.Conn // for udp.WrapListener
func (t *Transport) Apply(s *Settings)
func (t *Transport) Status() Status

func Routable(a netip.Addr) bool

type KeyStatus struct {
	Fingerprint string `json:"fingerprint"`
	Sending     bool   `json:"sending"`
	Received    int64  `json:"received"`
}

type AddrStatus struct {
	Addr     netip.AddrPort `json:"addr"`
	Routable bool           `json:"routable"`
}

type Status struct {
	Keys        []KeyStatus      `json:"keys"`
	PublicAddrs []AddrStatus     `json:"public_addrs"`
	Counters    map[string]int64 `json:"counters"`
}
```

One `Transport` exists per process. All its methods and the methods of the wrapped
sockets may be called concurrently, except that `ListenOut` runs once per socket, as in
Nebula. All fields of `Deps` are required. The product passes `SystemClock()` and
`SystemRandom()`, tests pass their own. These are normal parameters, so the product
contains no test option.

`Clock` has two methods because a `time.Time` cannot be built with a chosen monotonic
part, which tests of clock steps need. `Now` must not carry a monotonic reading, because
`time.Time.Sub` would use it and hide every clock step. A test checks that
`SystemClock().Now()` equals its own `Round(0)` with `==`.

Tests must not depend on the number or order of calls to `Random`.

`New` adds the attribute `subsystem=bok` to the logger. `cmd/bok` passes Nebula's logger
unchanged.

The log rate limit uses Nebula's `ratelimit` package, which has its own monotonic clock.
It does not follow `Deps.Clock`.

### 1.4 config

```go
package config

// Load reads the bok section and the key file. path is the value of -config.
// listenPort is Nebula's listen.port, 0 if it is dynamic or not set.
func Load(path string, listenPort int) (*transport.Settings, error)

// CheckPath refuses a -config that is neither a regular file nor a directory.
func CheckPath(path string) error

// HideKeys replaces everything that looks like a network key by bok1:(hidden).
func HideKeys(text []byte) []byte
```

`Load` has no side effects and keeps nothing. It returns either complete settings or an
error with a text from section 4.4. `cmd/bok` imports it as `bokconfig`, because Nebula
has a package of the same name.

## 2. Codec

All integers are big endian.

### 2.1 Keys

Text form: `bok1:` followed by exactly 44 characters of standard base64 (RFC 4648
section 4) with padding, 49 characters in total. Decoding is strict: unused bits must be
zero. Check the length before decoding, because Go's decoder skips line breaks.
`DecodeKey` accepts no surrounding white space. The key file parser removes it (section
4.3).

Derived values, each `HKDF-SHA256(secret, no salt, label, length)`:

| Value | Label | Length |
|---|---|---|
| `K_outer` | `bok1 header` | 32 |
| `K_inner` | `bok1 relayed body` | 32 |
| `K_seal` | `bok1 sealed` | 32 |
| fingerprint | `bok1 fingerprint` | 6 |

The fingerprint is written as 12 lower-case hexadecimal digits. It is independent of the
other keys and reveals nothing about them. It never appears on the wire, and computing it
requires the network key.

`Key` holds the ready ciphers and the fingerprint, not the secret.

### 2.2 Packet classes

`w0` is the first 32-bit word of the plaintext packet, `w4` the word at offset 16.

| Class | Condition | Format |
|---|---|---|
| Data | length >= 32, `w0 == 0x11000000` | masked |
| Relayed data | length >= 64, `w0 == 0x11010000`, `w4 == 0x11000000` | masked |
| Anything else | | sealed |

A relayed packet that contains a relayed packet falls into the last class. Nebula does
not create such packets.

### 2.3 Masked datagram

```
offset  size  content
0       16    AES-256(K_outer) of bytes 0..15
16      n-16  data: unchanged
              relayed data: XOR with AES-256-CTR(K_inner),
              first counter block = masked bytes 0..11 | 00 00 00 02
```

The counter is the last 32-bit word and increases by one per block.

Construction with GCM: `Seal(scratch[12:12], iv, body, nil)` with a 12-byte nonce equal to
the masked bytes 0 to 11 produces this stream, followed by a tag that is discarded. The
nonce is copied to the start of the same scratch buffer, because a local array would
escape to the heap. Scratch buffers come from a `sync.Pool` of `*[]byte` with an initial
capacity of 2048 and grow on demand. The capacity must be at least `12 + len(body) + 16`
before the call, and the result is copied from the slice that `Seal` returns.

`Unmask`:

1. Length below 32: return false.
2. Save bytes 0 to 15 in a local value, decrypt the block in place.
3. `0x11000000`: return true.
4. `0x11010000` and length >= 64: decrypt the body into the scratch buffer. If its first
   word is `0x11000000`, copy it back and return true.
5. Restore the saved bytes and return false.

### 2.4 Sealed datagram

```
offset  size  content
0       24    nonce
24      1     kind: 1 packet, 2 decoy             \
25      1     reserved, 0                          |
26      2     length L of the packet               |  XChaCha20-Poly1305(K_seal),
28      4     Unix time in seconds                 |  no additional data
32      4     destination                          |
36      L     packet                               |
36+L    P     padding, zeros                       /
36+L+P  16    tag
```

`Open` returns false in these cases, which the receiver all counts as foreign:

- the datagram is shorter than 52 bytes
- authentication fails
- `reserved` is not 0, or `kind` is neither 1 nor 2
- `36 + L + 16` exceeds the length of the datagram
- a packet has `L < 16`, or a decoy has `L != 0`

The content of the padding is not checked.

### 2.5 Destination

`CanonicalAddr` removes the zone, turns an IPv4-mapped address into IPv4, and turns an
address in 64:ff9b::/96 into the IPv4 address in its last four bytes.

`DestHash` is the first 4 bytes of `SHA-256(addr16 | port)`, where `addr16` is the
canonical address in 16-byte form (IPv4 as `::ffff:a.b.c.d`) and `port` has 2 bytes. The
invalid zero address counts as 16 zero bytes and must not cause a panic.

### 2.6 Padding

`MaxPadding(packetLen, maxDatagram, paddingMax)` is
`max(0, min(paddingMax, maxDatagram - Overhead - packetLen))`. The sender draws the
padding evenly from 0 to this value, both included. Decoys have an empty packet and the
padding `size - Overhead`, where `size` is drawn evenly from `SizeMin` to `SizeMax`.

### 2.7 Test vectors

Computed with a Python program that shares no code with Bok, and confirmed with the
prototype.

```
secret         000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
text           bok1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
K_outer        21a87130091183e90017a0103cb22ebf4f9b76b061c072696e1b137843c20ea2
K_inner        e223b0f237526c47c396bb524ca6e210d5a84fcf23ffb7640d4b5c1c5891d7af
K_seal         cf8cd282c1022bd7c32b5d2fd97ea205fc1570fbe381f524a6c83b4f2821b64c
fingerprint    cc00c3b29479
```

Data, 48 bytes:

```
plain          11000000010203040000000000000005
               404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
masked         4d7c9c26bf7accf04519079c8154d4b0
               404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
```

Relayed data, 80 bytes: a relay header, the packet above, and a 16-byte tag:

```
plain          110100000a0b0c0d0102030405060708
               11000000010203040000000000000005
               404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
               e0e1e2e3e4e5e6e7e8e9eaebecedeeef
masked         c9b55ba6cc5ff2a93c78165d82a0b60d
               aa3e4982319c83eb9d9e2895da14d71f
               bcc0c202329815e5d3ab8fd159e49f96223389f419bd5fbd2224b790a06116fb
               e3f77f3d1001333d0df4882b183d543d
```

Destinations:

```
203.0.113.10:23817               fe69ae0c
[::ffff:203.0.113.10]:23817      fe69ae0c
[64:ff9b::cb00:710a]:23817       fe69ae0c   (contains 203.0.113.10)
203.0.113.10:1                   fa0a4320
[2001:db8::10]:23817             9c8b8a6f
```

Sealed packet, kind 1, time 1767225600, sent to 203.0.113.10:23817, padding 9, 85 bytes:

```
nonce          a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7
packet         100000000000000000000000000000018081828384858687
datagram       a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7
               5295bcce88a74afa07feb84e3136385a589329459afda281851eee470653302f
               410227726c99ac067785220f16bd18470dc2902f0c399f6a50553a0a3f
```

Decoy, kind 2, time 1767225600, sent to [2001:db8::10]:23817, padding 12, 64 bytes:

```
nonce          c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
datagram       c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
               334b9385168781c3d9dfd962d0d5a0116757d5a5cb6383b7
               a6cdf8f82bef856dd755c8dc29a6ef2d
```

## 3. Transport

### 3.1 The wrapper

`Wrap` returns one of two types: `conn`, or `shutdownConn`, which contains a `conn` and
adds `Shutdown() error`. It returns the second one exactly if the socket has a method
`Shutdown() error`. In v1.12.0 that is the case on Linux only.

Both have the method `Unwrap() udp.Conn`, which the patch uses (section 6.1).

The socket is a named field, **not embedded**. All nine methods of `udp.Conn` are written
out. If a later Nebula version adds a method that sends packets, the build fails instead
of sending them undisguised. `Rebind`, `LocalAddr`, `IPv4Only`, `ReloadConfig`,
`SupportsMultipleReaders`, `Close` and `Shutdown` only forward the call.

`Wrap` asks the first socket for its port with `LocalAddr`. This port replaces port 0 in
`PublicAddrs`, now and after every `Apply`. Nebula opens all sockets of a process on the
same port. If `LocalAddr` fails, an error is logged and entries without a port match
nothing.

### 3.2 State

| State | Protection |
|---|---|
| active settings | `atomic.Pointer` to an immutable struct |
| replay cache, notes for `recv_error`, clock offset | one mutex |
| handshake burst table | a second mutex |
| counters | atomic, in the metrics registry |

The immutable struct holds the settings, the receive counter of each key, and a map from
`DestHash` to "globally routable". `Apply` builds a new one and swaps the pointer. A third
mutex makes `Wrap` and `Apply` exclusive, because a reload can arrive before the first
socket exists. Each `WriteTo`, each `WriteBatch` and each received datagram loads the
pointer once, so all sockets change together and no packet sees mixed settings.

`Apply` keeps the replay cache, the notes, the burst table and all counters. If two
entries of `PublicAddrs` have the same hash, the hash is routable if one of them is.

### 3.3 Sending: WriteTo

In this order:

1. `Mask` succeeds: count `bok.tx.masked` and write the packet.
2. Shorter than 16 bytes (a punch): send one decoy instead, and return the result of that
   write.
3. First byte `0x12` (`recv_error`): if no note exists for this address and index
   (section 3.7), count `bok.recv_error.held` and return nil.
4. First byte `0x10` and counter (bytes 8 to 15) equal to 1 (handshake 1): send junk if
   the burst table says so (section 3.8).
5. Seal with random padding and write. Count `bok.tx.sealed`.

The error of the inner `WriteTo` is returned unchanged, because Nebula compares and logs
it. A packet above `codec.MaxPacket` returns `codec.ErrTooLarge`.

`b` is changed in step 1 only. Nebula does not read tunnel data again after writing it.
The buffers of handshakes are resent and must stay unchanged.

Buffers for sealed datagrams come from a `sync.Pool` with an initial capacity of 2048 and
go back when the write has returned. All sockets of v1.12.0 have copied the data by then.

### 3.4 Sending: WriteBatch

1. If the lengths of `bufs` and `addrs` differ, return 0 and an error before changing
   anything.
2. Mask every buffer for which this is possible, in place.
3. If all were masked, pass the original slices on.
4. Otherwise build new slices. The caller's slices are not changed, only the bytes of
   masked packets.
   - A packet of at least 16 bytes with first byte `0x11` that was not masked is a relayed
     handshake, test or control packet. It is sealed into a buffer from the pool and keeps its position.
   - Any other packet does not occur in a batch in v1.12.0. It goes through `WriteTo` of
     the wrapper, so that all rules apply, and is left out of the new slices. It counts as
     written if `WriteTo` returns nil.
   - A packet that cannot be sealed is left out and not counted.
5. Return the number of packets that the inner `WriteBatch` reports, plus those written
   individually in step 4, and the error of the inner call unchanged.

Nebula compares the result with the number of its packets, so decoys never count. The
pool buffers go back after the inner call. `bok.tx.masked` is increased once per batch.

### 3.5 Receiving: ListenOut

`ListenOut` calls the inner `ListenOut` with its own two functions. The second one always
calls Nebula's `flush` and then resets the arena, also if every datagram was dropped.

For each datagram:

1. Shorter than 32 bytes, also empty: foreign.
2. `Unmask` with each key, in the order of the key file. On success count
   `bok.rx.unmasked` and the key, and pass on the same slice.
3. Shorter than 52 bytes: foreign.
4. `Open` with each key. No success: foreign.
5. Check the local clock for a step (section 3.6).
6. Time check, including the start check. Failure: `bok.drop.time`.
7. A decoy: count `bok.rx.decoys` and the key, stop.
8. Destination: if `PublicAddrs` is not empty and the hash is not in the map, count
   `bok.drop.destination`.
9. Nonce: if it is in the replay cache, count `bok.drop.replayed`. Otherwise add it.
10. Count `bok.rx.opened` and the key. If the destination is routable, add the note, call
    Nebula, and remove the note (section 3.7). Otherwise only call Nebula.

Every datagram increases exactly one of the `bok.rx.*` and `bok.drop.*` counters.

**Slices.** Masked packets stay in the receive buffer of the socket. The slice passed to
Nebula must have at least the capacity of its length, since `prepareSendVia` rebuilds a
forwarded packet in place and refuses it otherwise: it needs 16 bytes for the header, the
inner packet and 16 bytes for the tag, which is exactly the length received. Bok passes
the slice as it is, or for sealed packets a slice whose capacity equals its length, so
that nobody can write into the next packet.

**Arena.** Nebula uses received packets until `flush`, so sealed packets need memory that
lives as long. Each reader has an arena: a list of blocks of 64 KiB, which is enough for
any datagram. A datagram of n bytes takes n - 40 bytes. The space is only used up if
the packet is passed to Nebula, otherwise the next datagram gets it. `flush` resets the
position and keeps the blocks. The arena therefore never holds more than one batch of the
socket: with default settings 64 datagrams of up to 9001 bytes, with UDP offloads 64
buffers of up to 65535 bytes.

**Large datagrams.** Nebula's receive buffers have 9001 bytes (`udp.MTU`), larger
datagrams arrive truncated. A truncated sealed datagram is foreign, a truncated masked one
is passed on and fails in Nebula. A sealed Nebula packet can therefore have at most 8949
bytes.

**Flood.** Without the network key, a datagram costs one AES block and one failed
authentication per key (A 6), no allocation, no lock and no log line, apart from the
rate-limited one. It never changes any state except a counter. There is no rate limit on
packets, because a limit would let a flood block real peers.

### 3.6 Time, start, clock steps

`now` is `Clock.Now()`, `up` is `Clock.Uptime()`, `ts` is the time in the packet. All
comparisons use whole seconds as 64-bit integers. The time in the packet has 32 bits, so
the `bok1` format works until 7 February 2106. From then on, and with a clock before 1970,
all sealed packets are rejected.

- Time: reject if `|now.Unix() - ts| > 120`.
- Start: reject if `ts <= (now - (up - up0)).Unix()`, where `up0` is the uptime when `New`
  was called. The condition is evaluated for every packet. After about 121 seconds it
  follows from the time check, so there is no separate time limit.
- Clock step: `now - up` is compared with the value from the previous authenticated
  packet, the first one with the value at `New`. A difference of more than 2 seconds in
  either direction is logged. The stored value is updated each time.

A suspended machine also shows up as a clock step, because the monotonic clock stops on
some systems. The step has no effect except the log line.

### 3.7 Replay cache and recv_error notes

**Cache.** Groups of 10 seconds of uptime, each a `map[[16]byte]struct{}` with the first
16 bytes of the nonce. A group is deleted as a whole when its end is more than 241
seconds ago. This is one second more than A 5.6 says, because the time check works with
whole seconds. A lookup asks every group, at most 26, and took about 320 ns with a million
entries.

If the cache holds 2^20 entries and another one is added, the oldest group is deleted.
That can be the current one, if more than 2^20 packets arrive within 10 seconds. Check and
insertion happen under the same lock. The gauge `bok.nonces` follows the number of
entries. Expired groups are deleted when the next packet reaches the nonce check, so the
gauge does not fall on an idle node.

**Notes.** A `map[note]int` with the source address and the index (bytes 4 to 7 of the
packet) as key and the number of packets being processed as value. It has at most one
entry per reader. The note is removed with `defer`. Nebula passes the address it got from
the callback unchanged to `WriteTo`, so no conversion is necessary.

The note is set only if `PublicAddrs` contains the destination and `Routable` is true for
it. Without `public_addrs`, no `recv_error` ever leaves the node.

**Routable.** After `CanonicalAddr`, false for the invalid address and for these ranges,
otherwise true:

```
0.0.0.0/8        10.0.0.0/8       100.64.0.0/10    127.0.0.0/8
169.254.0.0/16   172.16.0.0/12    192.0.0.0/24     192.0.2.0/24
192.88.99.0/24   192.168.0.0/16   198.18.0.0/15    198.51.100.0/24
203.0.113.0/24   224.0.0.0/4      240.0.0.0/4

::/128           ::1/128          64:ff9b:1::/48   100::/64
100:0:0:1::/64   2001::/23        2001:db8::/32    2002::/16
3fff::/20        5f00::/16        fc00::/7         fe80::/10
fec0::/10        ff00::/8
```

Sources are the IANA special-purpose address registries for IPv4 and IPv6, read on
2026-12-29. The list also contains multicast, the deprecated ranges 192.88.99.0/24 and
fec0::/10, and Teredo and 6to4, for which the registry says "N/A". The registries mark a
few smaller ranges inside 192.0.0.0/24 and 2001::/23 as reachable. Bok ignores these
exceptions: most are anycast addresses, which by definition belong to several nodes.

The documentation ranges are not routable. Tests of the `recv_error` rule in isolated
networks use 192.31.196.0/24 and 2620:4f:8000::/48, which the registries mark as globally
reachable and which belong to no private party.

### 3.8 Junk and decoys

The burst table is a `map[netip.AddrPort]time.Duration` with the uptime of the last
handshake 1 per address, at most 4096 entries.

For each handshake 1: junk is due if the address has no entry or its entry is more than 30
seconds old. The entry is then set to the current uptime in any case. If a new entry
finds the table full, entries older than 30 seconds are deleted, and if there are none,
the oldest one. The scan took about 31 microseconds.

If junk is due, send a number of decoys drawn evenly from `CountMin` to `CountMax`, one
directly after the other, then the handshake. Stop at the first decoy that cannot be
written and do not report the error, since the handshake will report its own.

All decoys use the current time and the destination of the address they are sent to.
Junk belongs to `WriteTo` only. A relayed handshake is part of a relay packet and gets
none.

### 3.9 Counters

All are of type `metrics.Counter`, except `bok.nonces`, which is a `metrics.Gauge`. They
are registered in `New` in `Deps.Metrics`.

| Name | Counts |
|---|---|
| `bok.tx.masked` | tunnel data packets sent |
| `bok.tx.sealed` | sealed Nebula packets sent |
| `bok.tx.decoys` | decoys sent, as junk or instead of a punch |
| `bok.rx.unmasked` | masked datagrams passed to Nebula |
| `bok.rx.opened` | sealed datagrams passed to Nebula |
| `bok.rx.decoys` | decoys received |
| `bok.drop.foreign` | datagrams that no key accepts, or that are malformed |
| `bok.drop.time` | wrong time, or stamped before the start |
| `bok.drop.destination` | sent to an address not in `public_addrs` |
| `bok.drop.replayed` | nonce already seen |
| `bok.recv_error.held` | `recv_error` not sent |
| `bok.nonces` | entries in the replay cache |
| `bok.key.FINGERPRINT.received` | datagrams counted in `bok.rx.*` with this key |

Sent packets are counted before the write, whether it succeeds or not. When a key
disappears in a reload, its counter is removed from the registry. A key that comes back
starts at 0. Nebula's Prometheus export never forgets a value: there, a removed key keeps
its last count until the restart. Nebula's Prometheus export replaces the dots by underscores and puts the
configured namespace and subsystem in front.

`Status.Counters` contains all of them except those of the keys.

### 3.10 Log messages

All have the attribute `subsystem=bok`. Every line below is limited to one per minute
with `logging.RateLimited` and one limiter per line. Nebula's helper adds
`suppressed=N` if it held back lines before.

| Event | Level | Message | Fields |
|---|---|---|---|
| foreign | debug | `Dropped a packet that is not from this network` | `udpAddr`, `size` |
| wrong time | warn | `Dropped a packet with a wrong time, check the clocks of both nodes` | `udpAddr`, `seconds` |
| before the start | info | `Dropped a packet from before the start of this node` | `udpAddr` |
| destination | warn | `Dropped a packet sent to an address that is not in bok.public_addrs` | `udpAddr` |
| replayed | info | `Dropped a repeated packet` | `udpAddr` |
| `recv_error` held | debug | `Held back a recv_error` | `udpAddr` |
| cache full | warn | `Replay cache is full, dropped the oldest entries` | `dropped` |
| clock step | warn | `The local clock was changed or the system was suspended` | `seconds` |
| `LocalAddr` failed | error | `Cannot find out the port of the socket, entries of bok.public_addrs without a port match nothing` | `error`. Only at the start, no limit |

`udpAddr` is the address of the peer, as in Nebula's messages. `seconds` is the time in
the packet minus the local time, or the size of the step, positive if the clock moved
forward.

No log line, error or status output contains a key, a part of one, a nonce or packet
content. Fingerprints are allowed. Section 4.4 describes how keys in the wrong place are
hidden.

## 4. Configuration

### 4.1 Finding the section

The files are selected as Nebula's `config.C` does it:

- If the path is a file, it is used whatever its name is.
- If it is a directory, it is searched recursively, following symbolic links. Only names
  ending in `.yaml` or `.yml` count. Entries that cannot be examined are skipped.
- The absolute paths are sorted.

Each file is decoded into a `map[string]yaml.Node`. This applies YAML merge keys and
rejects duplicate keys and a root that is not a mapping, like Nebula's own decoder. An
empty file is allowed. Like Nebula, Bok reads the first document of a file only.

Exactly one file must have the key `bok`, whatever its value is. A file that is reachable
under several names, for example through symbolic links, counts once.

The path must lead to a regular file or a directory. A pipe is refused before Nebula's
loader reads it, because the files are read twice. `bok ctl -config` refuses it as well. A
pipe inside a directory is not detected: like Nebula, Bok waits for it.

### 4.2 The options

The section must be a mapping. It is decoded into a `map[string]yaml.Node` as well, and so
is `junk`. An alias is replaced by its target. Merge keys and aliases therefore work in the
section as in the rest of the file.

| Option | YAML type | Default | Valid |
|---|---|---|---|
| `key_file` | `!!str` | none, required | absolute path |
| `public_addrs` | sequence of `!!str` | empty | section 4.2.1 |
| `max_datagram` | `!!int` | 1232 | 576 to 1452 |
| `padding_max` | `!!int` | 512 | 0 to 1024 |
| `junk` | mapping | | options below |
| `junk.count_min`, `junk.count_max` | `!!int` | 2, 5 | 0 to 16, minimum not above maximum |
| `junk.size_min`, `junk.size_max` | `!!int` | 64, 512 | 52 to `max_datagram`, minimum not above maximum |

The type is the resolved tag of the node (`ShortTag`). A float such as `1232.0`, a quoted
number and a null value are wrong types. This applies to an option without a value as
well. All integer notations of YAML are allowed. An `!!int` that does not fit into an
`int` is out of range. YAML reads integers beyond 64 bits as floats, so they are a wrong
type. An option missing from `junk` has its
default, and the comparison of minimum and maximum uses the resulting values. A null key
is dropped by the decoder, as in the rest of the configuration.

#### 4.2.1 Public addresses

An entry is a text (`!!str`) with an IPv4 or IPv6 address, or `IPv4:port`, or `[IPv6]:port`, as accepted by
`netip.ParseAddr` and `netip.ParseAddrPort`. Not allowed are names, zones, port 0, and
the unspecified and multicast addresses. Duplicate entries are harmless and allowed.

An IPv6 address with a port needs brackets. `2001:db8::1:4242` without them is a valid
address, not a port, and cannot be detected as a mistake. For this reason Bok logs the
addresses at the start.

An entry without a port gets port 0 in `Settings`. It is an error if `listenPort` is 0. In
a reload, `listenPort` is the new value from the file, although the socket keeps its old
port.

### 4.3 Key file

1. The path must name a regular file. Symbolic links are followed, and the checks apply to
   the target. The type is checked before opening, so that a named pipe cannot block, and
   type and mode again on the open file, because it may have been replaced in between.
2. On Unix systems, the mode of the opened file must have no read or write permission for
   others (`mode & 0006 == 0`). Group and owner are not checked. On Windows nothing is
   checked.
3. The file must not be larger than 64 KiB. Read at most one byte more than that.
4. Lines end with LF. Spaces, tabs and CR are removed at both ends of each line. Empty
   lines and lines starting with `#` are ignored. All others must be a key, with nothing
   behind it. A byte order mark is not accepted.
5. One to four keys, none twice. Compare the decoded secrets, not the text.

### 4.4 Errors

`Load` returns the first error. The order is: files, section, unknown options in
alphabetical order, the options in the order of the table in section 4.2, key file.

`FILE` is an absolute path, `LINE` a line number, `NAME` the option, with the prefix
`junk.` where it applies. `LINE` is the line of the value. For an unknown option it is the
line of its name, and for a missing option or a wrong combination the line of the name of
the section it belongs to, `bok` or `junk`.

| Text | Case |
|---|---|
| `no config files found at PATH` | nothing to read |
| `PATH: not a regular file or directory` | for example a pipe |
| `FILE: ...` | the file cannot be read or decoded, text from Go or the YAML decoder |
| `no bok section in PATH` | |
| `bok section in more than one file: FILE, FILE` | |
| `FILE:LINE: bok: must be a mapping` | also for an empty section |
| `FILE:LINE: bok.NAME: unknown option` | |
| `FILE:LINE: bok.NAME: must be a string` | also `an integer`, `a list`, `a mapping` |
| `FILE:LINE: bok.NAME: must be between A and B` | |
| `FILE:LINE: bok.key_file: missing` | |
| `FILE:LINE: bok.key_file: must be an absolute path` | |
| `FILE:LINE: bok.public_addrs: entry N is not an address or address:port` | N starts at 1 |
| `FILE:LINE: bok.public_addrs: entry N has no port and listen.port is 0` | |
| `FILE:LINE: bok.junk: count_min is above count_max` | also `size_min is above size_max` |
| `key file PATH: ...` | the operating system's reason, without the path |
| `key file PATH: not a regular file` | |
| `key file PATH: accessible to all users (mode 0644)` | with the actual mode |
| `key file PATH: larger than 64 KiB` | |
| `key file PATH: line N: not a bok1 key` | |
| `key file PATH: line N: repeats the key in line M` | |
| `key file PATH: more than four keys` | |
| `key file PATH: no key` | |
| `key file PATH: line N: ...` | the Go runtime refuses an algorithm, for example in FIPS mode |

An error never contains the value of an option, because somebody may have put the key
there by mistake. The name of an unknown option is only printed if it consists of at most
32 characters `a-z`, `0-9` and `_`. Otherwise the text is `FILE:LINE: bok: unknown
option`.

Nebula loads the files first (section 5.3), so for unreadable files, syntax errors and
duplicate keys the user sees the message of Nebula's loader, for example
`FILE: yaml: ...` or `open FILE: permission denied`.

The YAML decoder quotes parts of the file in some errors, which can include a key that was
put in the wrong place. All output of the program except that of `keygen` therefore passes
`HideKeys`. It replaces everything after `bok1:`, and every text of 43 base64 characters
followed by `=`, by `(hidden)`. PEM blocks and SSH public keys (`AAAA...`) stay unchanged.
This includes the log, and with it the messages of Nebula.

Not hidden are a key wrapped over several lines or in `!!binary`, up to 7 characters of a key
without prefix in an error of the decoder, a key inside a PEM block, the reply to `reload`
through Nebula's SSH server, the text of a Go panic, and a key without prefix that was
entered as a flag on the command line.

## 5. Program

### 5.1 Command line

```
bok [-config PATH] [-test]     run a node, or only check the configuration
bok -version
bok -help
bok keygen
bok ctl [-config PATH] [-socket PATH] COMMAND [ARGUMENTS]
bok -config PATH ctl COMMAND   the same, as in Nebula
```

| Call | Output | Exit code |
|---|---|---|
| `-help`, `-h` | usage with all flags and subcommands on stdout | 0 |
| `-version` | `bok VERSION (nebula VERSION)` on stdout | 0 |
| `keygen` | one key line on stdout | 0, or 1 if the output cannot be written |
| `-test`, valid | log lines on stdout, among them Nebula's final configuration | 0 |
| unknown flag, command or superfluous argument | `bok: ...` and a hint on stderr, nothing starts | 1 |
| error in configuration or start | section 5.3 | 1 |
| fatal error while running | log line | 2 |
| normal end after SIGTERM or SIGINT | log line `Goodbye` | 0 |

If several flags are given, the order is `-help`, `-version`, then an argument behind the
flags, then `-test`. `keygen` accepts no arguments.

`VERSION` is the variable `main.version`, set by the makefile. Nebula's version comes from
`debug.ReadBuildInfo`, without the leading `v`. This works with `-trimpath` and `vendor/`.
The text `VERSION (nebula VERSION)` is also passed to `nebula.Main`, so the `version`
command and the statistics show it.

### 5.2 Default paths

| System | Configuration | Control socket |
|---|---|---|
| Linux | `/etc/bok/config.yml` | `/run/bok/ctl.sock` |
| macOS | `/etc/bok/config.yml` | `/var/run/bok/ctl.sock` |
| FreeBSD, other BSD | `/usr/local/etc/bok/config.yml` | `/var/run/bok/ctl.sock` |
| Windows | next to the program, `config.DefaultPath` of Nebula | `\\.\pipe\ProtectedPrefix\Administrators\bok-ctl` |

### 5.3 Startup

1. Parse the command line.
2. Create Nebula's logger on stdout, load the configuration with `config.C.Load`, apply the
   `logging` section.
3. `bokconfig.Load` with `listen.port`.
4. Set the default control socket (section 5.5).
5. Create the `Transport` with `metrics.DefaultRegistry` and set `udp.WrapListener` to its
   `Wrap` method.
6. Register the reload callbacks: first the one for logging, as Nebula's own command does,
   then Bok's (section 5.4).
7. Log the warnings and the line `Disguise is active` (section 5.7).
8. Call `nebula.Main`. With `-test`, stop here with exit code 0.
9. Register `bok-status` in `Control.Commands()`.
10. `Control.Start`, `localapi.Wire`, `go Control.ShutdownBlock`, notify systemd.
11. `Control.Wait`, then `Endpoints.Stop`.

Errors in steps 2 and 3 are printed on stderr as `bok: TEXT`. Errors of Nebula in steps 8
and 10 go to the log through `util.LogWithContextIfNeeded`, as in Nebula's command.

The checks in step 3 come before `nebula.Main`, which in test mode prints the
configuration. The printed configuration contains the path of the key file, not the key.

`bok -test` opens no socket and no tun device and writes nothing. It needs read access to
the configuration, the certificates and the key file, so it should run as the user of the
service. It does not check whether the port is free.

### 5.4 Reload

SIGHUP, `bok ctl reload` and the `reload` command of Nebula's SSH server all call
`config.C.ReloadConfig`. It reads the files and then calls the callbacks in the order of
their registration. Bok's callback comes before all of Nebula's and those of `localapi`.
It does this:

1. Set the default control socket again, because the settings are new.
2. Call `bokconfig.Load` with the original path and the new `listen.port`.
3. On an error: log `The bok section cannot be used, the previous settings stay active` as
   an error with the field `error`, and call `r.Failed()`. Nebula then reports the reload
   as completed with errors, and `bok ctl reload` ends with exit code 1.
4. Otherwise call `Transport.Apply`, log `Disguise settings reloaded`, and log the
   warnings.

There is one callback for all sockets. The `ReloadConfig` method of the wrapped sockets
only forwards.

| Change | Result |
|---|---|
| section removed or broken, key file broken | failed reload, old settings stay |
| file with a YAML error | Nebula calls no callback, everything stays |
| empty file | failed reload like a removed section, the node keeps running. Nebula applies the rest of the empty configuration: no firewall rules, and the control socket at its default path |
| `listen.port` changed | Nebula reports that a restart is required. Entries without a port keep the port of the socket |

### 5.5 Control socket

`localapi.Wire` starts the socket. Before that, if `local_api.control.socket` is missing,
null or empty, Bok sets it to the default from section 5.2 in `config.C.Settings`. If
`local_api` or `control` is missing or not a mapping, it is replaced by a new one. Nebula
ignores such a value anyway. All other keys stay as they are.

Bok never changes these maps in place, because other parts of Nebula may read them at the
same time. It copies `c.Settings`, `local_api` and `control`, sets `socket` in the copy,
and assigns the copy to `c.Settings`. `c.Settings` is nil after an empty file was loaded.

`local_api.info` has no default path in Nebula and needs no change.

`bok ctl` works like `nebula ctl`:

- `-socket` wins. Otherwise the socket comes from the file named by `-config`. If neither
  is given, the default configuration is used if it can be read, and otherwise the default
  socket.
- If the configuration named by `-config` cannot be read, or the configuration in use sets
  `local_api.control.enabled` to false, that is an error, as in Nebula.
- `bok ctl -h` prints the usage, exit code 0.
- The command line goes to `localapi.Client.InvokeLine` with the program name `bok ctl`.
  Without a command, it is `help`.
- `-config` and `-socket` are accepted before and after the command.
- `--` behind the command ends the search for these two flags.
- Output goes to stdout and errors to stderr, exit code 0 or 1. A refusal in JSON form goes
  to stdout, as in Nebula. A refusal by the node is
  printed as received, all other errors with the prefix `bok: `.

The socket belongs to the user of the service and accepts this user and root. Nebula's
key `local_api.control.group` opens it to a group.

### 5.6 bok-status

The command shows what A 5.8 needs for a key rotation. It takes no parameters, ignores
operands, and is also available through Nebula's SSH server.

```
$ bok ctl bok-status
version: 0.1.0 (nebula 1.12.0)
key: cc00c3b29479 sending, received 1234
key: 5f0e6d7c8b9a receiving, received 0
public_addr: 203.0.113.10:23817, not globally routable
bok.drop.destination: 0
bok.drop.foreign: 17
...
```

One line `key:` per key in the order of the key file. The first one is used for sending
and receiving. One line `public_addr:` per entry in canonical form with the actual port,
with the addition `globally routable` or `not globally routable`, or the single line
`public_addr: none`. Then the counters from section 3.9 in alphabetical order.

With `-json`, the output is one object with `version` and the fields of
`transport.Status`. An empty list is `[]`, not `null`.

### 5.7 Messages of the program

All with `subsystem=bok`. They contain fingerprints, never keys.

| Level | Message | Fields |
|---|---|---|
| info | `Disguise is active`, `Disguise settings reloaded` | `keys` (fingerprints), `publicAddrs` |
| warn | `bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered` | |
| warn | `listen.port 4242 is known as the port of Nebula, use another one` | |
| warn | `listen.send_recv_error is not "always", recovery after a crash takes longer` | |
| warn | `listen.accept_recv_error is not "always", recovery after a crash takes longer` | |
| warn | `static_host_map contains host names, their DNS queries are not disguised` | |

A lighthouse has `lighthouse.am_lighthouse` true, a relay `relay.am_relay`. The
`recv_error` options count as "always" under the same rules as in Nebula: the text
`always`, or any value except `never` and `private` for which `GetBool` with the default
true returns true.

The warnings appear at the start, with `-test`, and after each successful reload.

Without the attribute, as in Nebula's own command: `Failed to start`, `Error while running`,
`Stopped because of a fatal error`, `Failed to notify systemd`,
`Failed to reconfigure logger on reload` and `Goodbye`.

`listen.port` is cut to 16 bits before all checks, as Nebula does it.

### 5.8 systemd

On Linux, if `NOTIFY_SOCKET` is set, send `READY=1` to it after step 10 of section 5.3,
with a timeout of one second. A failure is logged as an error and otherwise ignored.

### 5.9 Protection against Nebula's faults

- `stats.path` with an invalid value makes Nebula v1.12.0 panic, also after a reload that was
  reported as successful. Bok checks it by registering it on an unused `http.ServeMux`. At
  the start and with `-test`, the error is `stats.path: not a valid path`. In a reload, Bok
  logs `stats.path is not a valid path, the previous value stays active`, calls `r.Failed()`
  and puts the previous value into the settings before Nebula's callbacks run.
- All output of the program except that of `keygen` shows control characters other than
  newline and tab as U+FFFD. Otherwise a compromised node could send commands to the terminal
  of an administrator who runs `bok ctl`.

Nebula accepts more values that stop it later. Bok does not check them. The manual page
bok-config(5) names the ones that are likely to be entered.

## 6. Build

### 6.1 Patch

`patches/nebula-v1.12.0.patch` changes the three files listed in A 7 and nothing else:

```diff
--- a/interface.go
+++ b/interface.go
@@ -660,7 +660,7 @@
 
 // statsEmitter updates the interface's gauges, the stats server runs it on its capture loop.
 func (f *Interface) statsEmitter() func() {
-	udpStats := udp.NewUDPStatsEmitter(f.writers)
+	udpStats := udp.NewUDPStatsEmitter(udp.Unwrap(f.writers))
 
 	certExpirationGauge := metrics.GetOrRegisterGauge("certificate.ttl_seconds", nil)
 	certInitiatingVersion := metrics.GetOrRegisterGauge("certificate.initiating_version", nil)
--- a/main.go
+++ b/main.go
@@ -227,10 +227,14 @@
 				Batch:    batchSize,
 				Offloads: c.GetBool("listen.udp_offloads", false),
 			}
+			if udp.WrapListener == nil {
+				return nil, fmt.Errorf("udp.WrapListener is not set")
+			}
 			udpServer, err := udp.NewListener(l, udpSettings)
 			if err != nil {
 				return nil, util.NewContextualError("Failed to open udp listener", m{"queue": i}, err)
 			}
+			udpServer = udp.WrapListener(udpServer)
 			udpServer.ReloadConfig(c, nil)
 			udpConns[i] = udpServer
 
--- /dev/null
+++ b/udp/wrap.go
@@ -0,0 +1,20 @@
+package udp
+
+// WrapListener is called with every new listener and returns the one that Nebula
+// uses instead. It has no default. Nebula refuses to start while it is nil, so
+// that a program cannot forget to set it.
+var WrapListener func(Conn) Conn
+
+// Unwrap returns the platform sockets behind conns. The Linux version of
+// NewUDPStatsEmitter needs them, because it asserts the concrete type. A wrapper
+// gives access to its socket with a method Unwrap() Conn.
+func Unwrap(conns []Conn) []Conn {
+	out := make([]Conn, len(conns))
+	for i, c := range conns {
+		if w, ok := c.(interface{ Unwrap() Conn }); ok {
+			c = w.Unwrap()
+		}
+		out[i] = c
+	}
+	return out
+}
```

When Nebula is upgraded, also check that `Shutdown` is still the only method that Nebula
looks for on a socket by type assertion, and that tunnel data is still not read after it
was written.

### 6.2 Make targets

| Target | Contract |
|---|---|
| `all` | default, same as `build` |
| `vendor` | `go mod verify`, `go mod vendor`, then the patch with `patch -F0`. Starts from an empty directory whenever `go.mod`, `go.sum` or `patches/` changed or an earlier run was interrupted. Fails if the patch does not fit |
| `build` | `build/bin/bok` and `build/bin/bok-cert`, static, `-trimpath`, for `GOOS` and `GOARCH`. Sets `main.version` for `bok` from `BOK_VERSION` or git, and `main.Build` for `bok-cert` to Nebula's version |
| `test` | `go vet` and all Go tests, and once more with the race detector where it works. No root, no network |
| `test-nebula` | Nebula's unit and end-to-end tests on a patched copy with a hook that returns the sockets unchanged |
| `test-net` | builds, then runs `test/net/run`, the tests with real nodes in network namespaces. Fails if it cannot run them |
| `deb` | the Debian package in `build/`, built without network access after `vendor` |
| `clean` | removes `build/` and `vendor/`, nothing else |
| `help` | lists the targets |

All targets set `CGO_ENABLED=0` (except for the race detector) and `GOTOOLCHAIN=local`,
return a non-zero exit code on failure, and write only below `build/` and `vendor/`.

## 7. Platforms

| System | This version |
|---|---|
| Linux amd64, arm64 | supported and tested on amd64, Debian package |
| Linux, other architectures | builds from source |
| Windows amd64, arm64 | builds, not tested. Console program, needs `wintun.dll`. No reload signal, use `bok ctl reload`. The permissions of the key file are not checked |
| macOS, FreeBSD | builds, not tested. No service files |
| Android, iOS | not supported |
| FIPS mode of Go, BoringCrypto | not supported. In enforced FIPS mode the start fails, because `codec.Derive` returns an error |

More than one routine works on Linux only, as in Nebula. Every change must compile for
`linux/amd64`, `linux/arm64`, `linux/arm`, `windows/amd64`, `darwin/arm64` and
`freebsd/amd64`.

## 8. Definition of done

For every package: `gofmt`, `go vet` and the tests with `-race` are clean, all exported
names have a comment, no TODO, no unused code. The tests listed here are written by the
implementer, in addition to the independent test suite.

**codec**

- all vectors from section 2.7
- the body stream equals `cipher.NewCTR` for lengths from 48 to 9000
- mask and unmask, seal and open: round trip over all relevant lengths, including the
  limits 31, 32, 63, 64, 51, 52, `MaxPacket` and `MaxPacket+1`
- each changed bit in the first 16 bytes of a masked datagram, and each changed bit of a
  sealed one, is rejected. For relayed data also bits 0 to 31 of the inner header
- a wrong key fails and leaves the datagram unchanged
- each malformed case from section 2.4, built with a correct tag
- key text: every wrong length, prefix, alphabet and non-zero unused bits
- `Mask` and `Unmask` do not allocate (`testing.AllocsPerRun`)
- fuzz targets `FuzzUnmask`, `FuzzOpen` and `FuzzDecodeKey`

**transport**, with a socket written for the tests, fixed clock and fixed random numbers

- `Shutdown` is present exactly if the socket has it, `Unwrap` returns the socket
- each step of sections 3.3, 3.4 and 3.5, with the resulting counters
- `WriteBatch` with a mix of masked and sealed packets, partial success and error of the
  inner socket. The caller's slices and sealed packets are unchanged
- slices of several sealed packets stay valid until `flush` and have the right capacity.
  `flush` is called for a batch in which everything was dropped
- time limits at 120 and 121 seconds in both directions, start check, clock step
- nonce expiry, full cache, clock step backwards
- `recv_error`: sent for a sealed packet to a routable entry, held back in every other
  case, also for another address or index, and after the callback has returned
- `Routable` for the first and last address of each range and its neighbours
- burst table: 30 seconds, repeated handshakes, 4097 addresses
- `Apply` during traffic on several sockets with the race detector, `Apply` before `Wrap`
- rate limit of the log lines, no key in any of them
- fuzz target `FuzzReceive` for the complete receive path
- masked packets do not allocate in either direction

**config**

- each row of the table in section 4.4, each limit in section 4.2
- file or directory, nested directories, symbolic links, other extensions, several files
- YAML: null, duplicate keys, merge keys, aliases, all types from section 4.2
- key file: CRLF, blank lines, comments, permissions 0600, 0640, 0644 and 0602, symbolic
  link, pipe
- no error text contains a key that was put in the wrong place

**cmd/bok**

- every row of the table in section 5.1, run as a program
- reload with an empty file: failed reload, the node keeps running
- a node with `tun.disabled: true` as a normal user: start, `bok-status` as text and JSON,
  reload with a new key, reload with a broken section, stop
- default control socket for a missing, null, empty and set value, at start and after a
  reload
- each warning in section 5.7

## 9. Deviations and additions

Differences from ARCHITECTURE.md:

1. The start check applies always and not only for 120 seconds (section 3.6). It closes a
   gap of one second at the end of the period and is simpler. Nothing else changes.
2. Nonces are kept for 241 instead of 240 seconds (section 3.7), for the same reason.
3. Small globally reachable ranges inside 192.0.0.0/24 and 2001::/23 count as not routable
   (section 3.7).
4. The configuration has its own package `internal/config`. A 8 places it in
   `internal/transport`.

Additions where ARCHITECTURE.md is silent:

5. A key file that others can write to is rejected, not only one that they can read.
6. `public_addrs` rejects unspecified and multicast addresses, zones and port 0.
7. Malformed but authenticated packets count as foreign.
8. Default paths for the configuration and for control sockets other than on Linux.
9. The command `bok-status`. `bok ctl` alone prints the help, as in Nebula.
10. Clock steps are noticed with the next authenticated packet, from 2 seconds on.
11. Values of options never appear in errors.

## 10. Traceability

| ARCHITECTURE.md | Requirement | Here |
|---|---|---|
| 2.2 (1) | content looks random, relayed like direct | 2.2, 2.3, 2.4 |
| 2.2 (2) | no fixed sizes or session start | 2.6, 3.3, 3.8 |
| 2.2 (3) | silent to probes | 3.5, 3.7 |
| 2.2 (4) | Nebula's logic unchanged | 3.1, 6.1 |
| 2.2 (5) | data packets do not grow | 2.3 |
| 2.2 (6) | relays work | 2.2, 3.4, 3.5 |
| 2.2 (7) | less than 5% throughput loss | 2.3, 3.4, 8 |
| 2.2 (8) | portable, small | 1.1, 7 |
| 2.3 | crafted, modified, replayed packets | 2.4, 3.5 to 3.7 |
| 2.4 | outside the scope, plain Nebula | no function. Failure is a timeout, 3.5 |
| 5.1 | placement, wrap directly after creation | 3.1, 6.1 |
| 5.2 | choice of the format | 2.2, 3.3 |
| 5.3 | masked format and its checks | 2.3 |
| 5.4 | sealed format, destination, padding, kinds | 2.4 to 2.6 |
| 5.5 | order of receiving | 3.5 |
| 5.6 | `recv_error` rule, routable addresses | 3.3, 3.7 |
| 5.6 | time, start, destination, nonce | 3.5 to 3.7 |
| 5.6 | `public_addrs`, ports, NAT64, warning | 2.5, 3.1, 4.2.1, 5.7 |
| 5.6 | state shared by all routines | 3.2 |
| 5.6 | clock errors and steps logged | 3.6, 3.10 |
| 5.7 | junk, punches, table of 4096 | 3.3, 3.8 |
| 5.8 | key text, file, derivation, `keygen` | 2.1, 4.3, 5.1 |
| 5.8 | rotation, fingerprints, counters per key | 3.2, 3.9, 5.4, 5.6 |
| 5.8 | unknown prefix refused | 2.1, 4.4 |
| 5.9 | options, limits, strictness | 4.2 to 4.4 |
| 5.9 | several files | 4.1 |
| 5.9 | reload | 5.4 |
| 5.9 | `send_recv_error`, `accept_recv_error` | 5.7 |
| 5.10 | counters, limited log lines | 3.9, 3.10 |
| 5.11 | MTU | 2.6. Recommendation for `tun.mtu` in the README |
| 6 | buffers | 1.2, 3.3 to 3.5 |
| 6 | batching, return value, `flush` | 3.4, 3.5 |
| 6 | concurrency, pool, no allocation | 1.2, 2.3, 3.2 |
| 6 | counter mode with GCM | 2.3 |
| 6 | no FIPS | 7 |
| 7 | module, patch, build, vendor | 6.1, 6.2 |
| 7 | Nebula's tests with the hook | 6.2 |
| 7 | `bok -test` prints the configuration | 5.3 |
| 7 | `bok ctl`, control socket, reload of the default | 5.4, 5.5 |
| 7 | `nebula-cert` unchanged | 6.2 |
| 7 | systemd notification | 5.8 |
| 7 | `Shutdown` exposed only if present | 3.1 |
| 8 | layout, toolchain, static binaries | 1.1, 6.2 |
| 8 | Debian package | 6.2. Content as in A 8 |
| 8 | Windows, other systems | 7 |

Required tests in A 10:

| Test | Basis here |
|---|---|
| each transformation, wrong keys, limits, changed bits | 2.2 to 2.7, 8 |
| fuzz tests of the receive path | 3.5, 8 |
| real nodes, direct and relayed, inspection of captures | 2.2 to 2.6, 3.8, 6.2 (`test-net`) |
| attacks from the table | 3.5 to 3.7, addresses for tests in 3.7 |
| Bok against plain Nebula | 3.5 |
| rotation, restart, address change, wrong clocks | 3.2, 3.6, 5.4, 5.6 |
| throughput and latency | 6.2 (`test-net`), limits in A 2.2 |

## 11. Experiments

Done for this document with Go 1.27.5 on Linux amd64, using the patched v1.12.0 and the
prototype:

| Question | Result |
|---|---|
| Do an independent program and the prototype agree on the vectors? | Yes, for all masked and sealed vectors and destinations. The prototype has no fingerprint, so that value has one source |
| Can `Mask` and `Unmask` work as in section 2.3 without allocation? | Yes. Both together: 30 ns for data, 700 ns for 1364 bytes of relayed data. Rejecting a foreign header: 8 ns |
| Does a failed `Open` change the datagram? | No, it clears the output buffer. The exact capacity is enough |
| Does Go's base64 decoder accept other forms? | Without strict mode it accepts non-zero unused bits, and it skips CR |
| How does the YAML decoder treat the cases in section 4? | Decoding into `map[string]yaml.Node` follows merge keys and rejects duplicate keys. It drops null keys. Decoding into `int` accepts `1232.0`, so the tag must be checked |
| Does `-test` work as a normal user? | Yes |
| Can a node run as a normal user? | Yes, with `tun.disabled: true` |
| Do the default socket and `bok-status` work, also after a reload? | Yes, also with an empty `local_api:` |
| What does a failed callback cause? | `Config reload completed with errors, review the logs`, and the client gets a refusal |
| Is Nebula's version available in a static build from `vendor/`? | Yes, from the build information |
