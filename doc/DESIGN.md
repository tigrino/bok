# Bok implementation design

Author: Albert 'Tigr' Zenkoff
Status: Reviewed
Date: 2026-12-30

This document fixes the implementation details that [ARCHITECTURE.md](ARCHITECTURE.md)
leaves open. ARCHITECTURE.md is the source of truth for behaviour and reasons. "A 5.6"
means its section 5.6. Differences and additions are listed in section 9.

Nebula facts were checked in the source of v1.12.0. Section 11 lists the experiments.

## 1. Packages

### 1.1 Layout and dependencies

```
cmd/bok/main.go            command line, configuration files, local sockets
cmd/bok/ctl.go             "bok ctl", default control socket
cmd/bok/enroll*.go         "bok enroll" and "bok network-code" (section 13.7)
cmd/bok/terminal_linux.go  questions on the terminal (section 13.7)
cmd/bok/invite*.go         "bok invite" (section 14.3)
cmd/bok/defaults_*.go      default paths per platform
cmd/bok/notify_linux.go    systemd notification, notify_other.go is empty
cmd/libbok/bok.h           the C interface, written by hand (section 12.1)
cmd/libbok/exports.map     the visible functions (section 6.3)
cmd/libbok/main.go         the exported functions
internal/node/             start, reload, stop, status, warnings, refused values
internal/libbok/           the library without its C interface (section 12)
internal/enroll/           formats, codes and checks of the enrolment (sections 13, 14)
internal/codec/            wire formats and keys
internal/transport/        socket wrapper and everything with state
internal/config/           the bok section and the key file
```

| Package | Imports from this project | Imports from Nebula |
|---|---|---|
| `codec` | none | none |
| `transport` | `codec` | `udp`, `config`, `logging`, `ratelimit` |
| `config` | `codec`, `transport` (only the type `Settings`) | none |
| `node` | `transport` | `nebula`, `udp`, `config`, `commands`, `logging`, `overlay` |
| `enroll` | `codec` | `cert` |
| `cmd/bok` | `codec`, `config`, `enroll`, `libbok`, `node`, `transport` | `nebula`, `cert`, `config`, `localapi`, `commands`, `logging`, `util` |
| `libbok` | `codec`, `config`, `enroll`, `node`, `transport` | `nebula`, `cert`, `config`, `logging`, `overlay`, `util` |
| `cmd/libbok` | `libbok` | none |

Third-party packages: `codec` uses `golang.org/x/crypto/chacha20poly1305`, `enroll` uses the same
and `golang.org/x/crypto/cryptobyte`. `config`, `libbok` and `cmd/bok` use `go.yaml.in/yaml/v3`.
`transport`, `node`, `libbok` and `cmd/bok` use `github.com/rcrowley/go-metrics`. `transport`,
`libbok` and `cmd/bok` use `golang.org/x/sys`. Only `cmd/bok` uses `github.com/skip2/go-qrcode`
and `golang.org/x/term`. All are already part of Nebula's build, at the versions in `go.mod`.
With `bok enroll`, `go-qrcode` and `x/term` become direct requirements there, and `go.sum` does
not change.

Work on the program was split into three parts: `codec`, `transport`, and the program, which
consists of `config` and `cmd/bok`. The signatures in sections 1.2 to 1.6, 13.1 and 14.1 are
fixed. Unexported names in this document are suggestions. No other identifier is exported.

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

`SystemClock` measures the uptime with `CLOCK_BOOTTIME` on Linux and Android, through
`unix.ClockGettime` from `golang.org/x/sys`, and with Go's monotonic clock on all other
systems. If the first call fails, it uses Go's clock from the beginning and never changes
between the two. A call takes about 200 ns and is made only for sealed packets and
handshakes.

`Clock` has two methods because a `time.Time` cannot be built with a chosen monotonic
part, which tests of clock steps need. `Now` must not carry a monotonic reading, because
`time.Time.Sub` would use it and hide every clock step. A test checks that
`SystemClock().Now()` equals its own `Round(0)` with `==`.

Tests must not depend on the number or order of calls to `Random`.

`New` adds the attribute `subsystem=bok` to the logger. `cmd/bok` passes Nebula's logger
unchanged.

The log rate limit uses Nebula's `ratelimit` package, which has its own monotonic clock.
It does not follow `Deps.Clock`, and it stops while the system sleeps. The limits then last
longer, which does no harm.

### 1.4 config

```go
package config

// Load reads the bok section and the key file. path is the value of -config.
// listenPort is Nebula's listen.port, 0 if it is dynamic or not set.
func Load(path string, listenPort int) (*transport.Settings, error)
```

```go
// LoadSection reads the bok section like Load, but without its keys, and does not check
// key_file. For "bok invite -settings".
func LoadSection(path string, listenPort int) (*transport.Settings, error)

// ParseSection reads the bok section from the text of one YAML file. The settings have
// no keys. key_file is neither required nor checked.
func ParseSection(text []byte, listenPort int) (*transport.Settings, error)

// ParseKeys reads the content of a key file.
func ParseKeys(text []byte) ([]*codec.Key, error)

// Clean makes text safe for logs and terminals: it hides secrets and replaces control
// characters and bytes that are not UTF-8 (sections 4.4 and 5.9).
func Clean(text []byte) []byte

// HideKeys is the first part of Clean, CheckPath belongs to section 4.1.
func HideKeys(text []byte) []byte
func CheckPath(path string) error

// HideSecrets returns a copy of the settings of Nebula without the keys that somebody has
// put into the wrong option.
func HideSecrets(settings map[string]any) map[string]any
```

```go
// ReadSecretFile reads a file by rules 1 to 3 of section 4.3.
func ReadSecretFile(path string) ([]byte, error)

// ParseSecrets reads the content of a key file like ParseKeys, but returns the keys
// themselves. Only for "bok enroll" and "bok invite", which have to pass them on.
func ParseSecrets(text []byte) ([][codec.KeyLen]byte, error)
```

`ReadSecretFile` and `ParseSecrets` belong to the enrolment and the invitations. `Load` also
uses the first one, and `ParseKeys` shares its code with the second one, so the rules exist
once.

`LoadSection`, `ParseSection` and `ParseKeys` share the code of `Load`, so all rules and limits of
section 4 apply to them. `Load` has no side effects and keeps nothing. It returns either complete
settings or an error with a text from section 4.4. `cmd/bok` imports it as `bokconfig`, because
Nebula has a package of the same name.

### 1.5 node

```go
package node

type Options struct {
	Config  *config.C             // loaded, belongs to the node from now on
	Log     *slog.Logger
	Metrics metrics.Registry      // for the counters of Bok
	Version string                // result of Version
	Device  overlay.DeviceFactory // nil means the device of the platform

	// Load returns the settings of Bok for Config. Called by New and in every reload.
	Load func(c *config.C) (*transport.Settings, error)
	// Prepare changes Config before Nebula sees it. Called by New, and in every reload
	// before everything else, also before logging, Load and the check of values. It must
	// not change maps in place. May be nil.
	Prepare func(c *config.C)
}

type Node struct{ /* unexported */ }

func New(o Options) (*Node, error)
func (n *Node) Create(test bool) error   // nebula.Main
func (n *Node) Start() error             // Control.Start
func (n *Node) Control() *nebula.Control // nil before Create and after Create(true)
func (n *Node) Status() Status

// Status is the result of bok-status.
type Status struct {
	Version string `json:"version"`
	transport.Status
}

func Version(bok string) string // "BOK (nebula NEBULA)"
func NebulaVersion() string
func CheckValues(c *config.C) error // section 5.9
func Warnings(c *config.C, s *transport.Settings) []string // section 5.7

// SetOption changes one option, "a.b.c", in a copy of the maps on the way.
func SetOption(c *config.C, option string, value any)

// ListenPort returns listen.port as Nebula uses it, cut to 16 bits.
func ListenPort(c *config.C) int
```

`New` applies the `logging` section, calls `Load`, `CheckValues` and `Prepare`, creates the
`Transport`, registers the reload callback, and logs the warnings and `Disguise is active`.
This is the order of steps 2 to 7 in section 5.3, so the messages of the program stay the
same.

`Create` sets `udp.WrapListener` and calls `nebula.Main`. On success it registers
`bok-status`. If Nebula panics in this call, `Create` closes the device and the sockets that
were already created and lets the panic continue. Nebula itself closes them only when it
returns an error. After a panic in `Start`, the caller calls `Control().Stop()`, which closes
everything.

Stopping needs no function of its own: `Control().Stop()` and `Control().Wait()`.

`udp.WrapListener` is a global variable of Nebula. Only one node can be created at a time in
a process. The callers ensure this.

### 1.6 libbok

```go
package libbok

// Library runs at most one node at a time. All methods may be called concurrently. A
// Library must not be copied.
type Library struct {
	BokVersion string // set before the first call
	/* unexported */
}

func (l *Library) Version() string                      // JSON
func (l *Library) Check(config, keys, pki string) string // JSON
func (l *Library) Start(config, keys, pki string, tunFD, logFD int) string
func (l *Library) Wait() string
func (l *Library) Stop()
func (l *Library) Rebind()
func (l *Library) Reload(config, keys, pki string) string
func (l *Library) Status() string // JSON
func (l *Library) GenerateNetworkKey() string
func (l *Library) GenerateNodeKeys() string // JSON
func (l *Library) EnrollRequest(name, nodeKey string) string      // JSON, section 13.9
func (l *Library) EnrollOpen(state, reply, knownCA string) string // JSON, section 13.9
func (l *Library) InviteOpen(invitation string, scanned bool, password, knownCA string) string // JSON, section 14.5
```

The methods correspond to the C functions in sections 12, 13.9 and 14.5. An empty result means NULL.
Each method catches panics itself, so that Go tests can check this and `cmd/libbok` only
converts.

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
     handshake, test or control packet. It is sealed into a buffer from the pool and keeps its
     position.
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

On Linux and Android the uptime includes the time in which the system sleeps. Sleep therefore
is no clock step, the calculated start does not move, and nonces and entries of the burst
table expire during sleep. This is safe: a nonce is needed only as long as the time stamp of
its packet is accepted, and the wall clock continues as well. On other systems, a suspended
machine also shows up as a clock step. The step has no effect except the log line.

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
its last count until the restart. It also replaces the dots by
underscores and puts the configured namespace and subsystem in front.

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

An entry is a text (`!!str`) with an IPv4 or IPv6 address, or `IPv4:port`, or `[IPv6]:port`, as
accepted by `netip.ParseAddr` and `netip.ParseAddrPort`. Not allowed are names, zones, port 0,
and the unspecified and multicast addresses. Duplicate entries are harmless and allowed.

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
put in the wrong place. All output of the program except that of `keygen` and QR codes therefore
passes `HideKeys`. It replaces these texts by `(hidden)`:

- everything after `bok1:`, and after `bokstate1:`, the state of an enrolment. Also `bokinv1:` and
  `bokpart1:`, see section 14.6. An address such as
  `bok1:4000`, the prefix with 1 to 5 digits, stays unchanged, because a computer can have this
  name. This does not apply if `...` follows, because the YAML decoder shows only the first 7
  characters of a value
- 43 base64 characters followed by `=`
- a word of exactly 43 base64 characters with an upper case letter, a lower case letter and a
  digit, which is a key without prefix and `=`. It must not touch `=`, `_`, `-`, `.` or another
  base64 character, not begin with `/`, and not follow `SHA256:`, the fingerprint of an SSH key

A PEM block whose label ends in `PRIVATE KEY` is replaced as a whole, including its first and
last line, by `(private key hidden)`. This also works for the
escaped line breaks of a log line or of JSON. If the last line of the block is missing,
everything up to the end of the text is replaced. Private keys are replaced in a first pass of
their own, before other PEM blocks are recognised. Otherwise a damaged block of another kind
could hide the beginning of a private key. All other PEM blocks and SSH public keys
(`AAAA...`) stay unchanged. This includes the log, and with it the messages of Nebula.

The filter alone is not enough. Nebula splits some values, for example at a slash, or changes
them to lower case before it quotes them, and the parts no longer look like a key. Program and
library therefore replace misplaced keys in the settings with `HideSecrets` before Nebula sees
them, at the start and in every reload. `pki.ca`, `pki.cert`, `pki.key` and `sshd.host_key` stay
as they are. So do `group`, `groups`, `host`, `ca_name` and `ca_sha` in firewall rules, because a
changed name would never match, and Nebula prints them only whole.

`Clean` also replaces control characters and the characters of the Unicode category Cf, which
are invisible or change the direction of text, by U+FFFD.

Not hidden are a key wrapped over several lines or in `!!binary`, up to 7 characters of a key
without prefix in an error of the decoder, a network key inside a PEM block of another kind,
a key without prefix and `=` that begins with `/`, contains no digit or directly touches one of
the characters above, as in `192.0.2.1/KEY`, the first half of the 64
bytes of a CA key without its PEM lines, the reply to `reload`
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
bok enroll [FLAGS] REQUEST     create the reply for a phone, section 13.7
bok network-code FILE          print the code of the network, section 13.7
bok invite [FLAGS] NAME        invite a phone, section 14.3
```

| Call | Output | Exit code |
|---|---|---|
| `-help`, `-h` | usage with all flags and subcommands on stdout | 0 |
| `-version` | `bok VERSION (nebula VERSION)` on stdout | 0 |
| `keygen` | one key line on stdout | 0, or 1 if the output cannot be written |
| `enroll` | result on stdout, questions on the terminal | 0, or 1 if no reply was written |
| `network-code` | the CAs and the code on stdout | 0, or 1 without a usable CA certificate |
| `invite` | result on stdout, everything else on the terminal | 0, or 1, section 14.3 |
| `-test`, valid | log lines on stdout, among them Nebula's final configuration | 0 |
| unknown flag, command or superfluous argument | `bok: ...` and a hint on stderr, nothing starts | 1 |
| error in configuration or start | section 5.3 | 1 |
| fatal error while running | log line | 2 |
| normal end after SIGTERM or SIGINT | log line `Goodbye` | 0 |

If several flags are given, the order is `-help`, `-version`, then an argument behind the
flags, then `-test`. `keygen` accepts no arguments, `network-code` exactly one
that does not begin with a hyphen. No flags may stand before it.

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

Steps 2 to 9 use package `node`, except for loading the files and the control socket.

1. Parse the command line.
2. Create Nebula's logger on stdout, load the configuration with `config.C.Load`, hide
   misplaced keys (section 4.4), apply the `logging` section.
3. `bokconfig.Load` with `listen.port`, then the check of the values in section 5.9.
4. Set the default control socket (section 5.5).
5. Create the `Transport` with `metrics.DefaultRegistry`.
6. Register Bok's reload callback (section 5.4). It also applies the `logging` section.
7. Log the warnings and the line `Disguise is active` (section 5.7).
8. Set `udp.WrapListener` to the `Wrap` method of the `Transport` and call `nebula.Main`. With
   `-test`, stop here with exit code 0.
9. Register `bok-status` in `Control.Commands()`.
10. `Control.Start`, register SIGTERM and SIGINT, `localapi.Wire`, start the goroutine that waits
    for a signal, logs `Caught signal, shutting down` and calls `Control.Stop`, notify systemd.
    `Control.ShutdownBlock` is not used, because it registers the signals only in the background:
    one directly after the notification would end the process and leave the control socket.
11. `Control.Wait`, then `Endpoints.Stop`. After a signal, the program waits at most 1 second
    longer than until the state is `StateStopped`, because with `tun.disabled` a reader of Nebula
    can stay behind for ever.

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

1. Call `Prepare`. In the program it hides misplaced keys (section 4.4) and sets the default
   control socket again, because the settings are new.
2. Apply the `logging` section.
3. Check the values of section 5.9 and restore the previous ones where necessary.
4. Call `Load`, in the program `bokconfig.Load` with the original path and the new
   `listen.port`.
5. On an error: log `The bok section cannot be used, the previous settings stay active` as
   an error with the field `error`, and call `r.Failed()`. Nebula then reports the reload
   as completed with errors, and `bok ctl reload` ends with exit code 1.
6. Otherwise call `Transport.Apply`, log `Disguise settings reloaded`, and log the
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

**Refused values.** With these values Nebula v1.12.0 panics or uses up the memory. "Memory"
means more than some hundred megabytes. The check reads each option as Nebula does, with
`GetInt`, `GetUint32`, `GetDuration` and `GetString`, so a value that Nebula replaces by its
default is not refused.

| Option | Error text after `OPTION: ` | Without the check |
|---|---|---|
| `counters.try_promote`, `counters.requery_every_packets` | `must not be 0` | panic with the first tunnel, also after a reload |
| `lighthouse.interval` | `must be between 0 and 9223372036` | panic, also in a reload |
| `handshakes.try_interval` | `must be greater than 0 and at most 1h` | panic |
| `handshakes.retries` | `must be between 0 and 1000` | panic or memory, also with negative numbers |
| `handshakes.trigger_buffer` | `must be between 0 and 1048576` | panic or memory |
| `handshakes.query_buffer` | `must not be above 1048576` | memory |
| `timers.connection_alive_interval`, `timers.pending_deletion_interval` | `must be between 1 and 604800` | panic or memory |
| `static_map.cadence`, only if `static_host_map` contains a name | `must be greater than 0` | panic, also in a reload |
| `firewall.conntrack` | `the longest timeout must not be more than 1000000 times the shortest` | panic or memory, also in a reload |
| `firewall.conntrack.routine_cache_timeout` | `must not be negative` | panic |
| `listen.batch` | `must not be above 1024` | memory. The kernel reads at most 1024 at once |
| `routines`, `tun.routines`, `listen.routines` | `must not be above 256` | too many threads or memory. The kernel allows 256 queues for a tun device |
| `tun.routines` and `listen.routines` both below 1, if `routines` is not set | `tun.routines: must be at least 1` | panic |
| `tun.tx_queue`, only with `tun.disabled` | `must be between 0 and 1048576` | panic or memory |
| `stats.path`, only for Prometheus | `not a valid path` | panic, also after a reload |
| `stats.namespace`, `stats.subsystem`, only for Prometheus | `not valid UTF-8` | panic, also after a reload. Possible with `!!binary` |

Limits are compared as 64-bit integers, since `9223372036` does not fit into an `int` on 32-bit
systems.

The timeouts in the row `firewall.conntrack` are `tcp_timeout`, `udp_timeout` and
`default_timeout` with their defaults. Values of 0 or less there are errors in Nebula
already, and the check leaves them to it. An upper limit of `retries` and `try_interval` also
excludes an overflow of their product.

`stats.path` is checked by registering it on an unused `http.ServeMux`. The checks run in the
order of the table and report the first error. At the start and with `-test` it is printed
like an error in the `bok` section.

**In a reload**, Bok's callback checks each row before Nebula's callbacks run. For each
row that is violated it

1. logs `An option would stop the node, its previous value stays active` as an error with the
   field `error`, which contains the text above. For `stats.path` the text remains
   `stats.path is not a valid path, the previous value stays active`
2. calls `r.Failed()`
3. restores all options of this row in `c.Settings` to the values of the last accepted
   configuration. An option that was missing there is removed.

The node continues, and all other changes apply. This applies also to options that Nebula
reads only at the start.

An accepted value can be without effect at first, and a reload can activate it, for example
`static_map.cadence: 0` when `static_host_map` gets its first name. The previous value does not
help then, so the option that activates it is restored as well (`static_host_map`,
`stats.type`, `tun.disabled`).

All output of the program except that of `keygen` and QR codes shows control characters other than
newline and tab as U+FFFD. Otherwise a compromised node could send commands to the terminal
of an administrator who runs `bok ctl`.

The list comes from the source and from an experiment (section 11). It cannot be complete
for future versions, so the experiment must be repeated when Nebula is upgraded.

## 6. Build

### 6.1 Patch

`patches/nebula-v1.12.0.patch` changes the four files listed in A 7 and nothing else:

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
--- a/remote_list.go
+++ b/remote_list.go
@@ -208,6 +208,11 @@
 	wg.Wait()
 }
 
+// maxDNSRemotes caps how many addresses Bok keeps from one DNS answer for a static_host_map
+// name. Without it a hostile or misconfigured server could return thousands, and Nebula would
+// send handshakes and junk to every one of them.
+const maxDNSRemotes = 8
+
 // applyLookup returns the addresses to use for a hostname given the previous ones and a lookup result.
 // Only a not found answer clears them, a stale lighthouse address costs a handshake but an empty set costs everything.
 // darwin also reports not found while offline, that's harmless since nothing is reachable and the next handshake
@@ -225,6 +230,12 @@
 	for _, a := range addrs {
 		out = append(out, netip.AddrPortFrom(a.Unmap(), port))
 	}
+	// Sort before capping so the kept set does not change when the server rotates its answers,
+	// which would otherwise log a change on every lookup.
+	if len(out) > maxDNSRemotes {
+		slices.SortFunc(out, netip.AddrPort.Compare)
+		out = out[:maxDNSRemotes]
+	}
 	return out
 }
 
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
| `test-net` | builds program and library, then runs `test/net/run`, the tests with real nodes in network namespaces. Fails if it cannot run them |
| `libbok` | `build/libbok/libbok.so` and `bok.h` for the local system. Needs a C compiler (`CC`) |
| `android` | the library for Android, section 6.3 |
| `deb` | the Debian package in `build/`, built without network access after `vendor` |
| `clean` | removes `build/` and `vendor/`, nothing else |
| `help` | lists the targets |

All targets set `CGO_ENABLED=0` (except for the race detector and the library) and
`GOTOOLCHAIN=local`, return a non-zero exit code on failure, and write only below `build/` and
`vendor/`.

`test` also runs `go vet` for `GOOS=android GOARCH=arm64` on `./internal/...`. This is the only
Android architecture that Go can check without a C compiler for Android. It also runs `GOOS=linux
GOARCH=arm go vet ./...`, to find numbers that do not fit into 32 bits. If a C compiler for the
local system exists, it runs `go vet` on `cmd/libbok` with `CGO_ENABLED=1`, which also compares
`bok.h` with the exported functions. Without cgo, `./...` leaves `cmd/libbok` out without an
error, so `build`, `deb` and their requirements do not change.

### 6.3 The library

Both targets call

```
GOENV=off GOAMD64=v1 GO386=sse2 GOARM64=v8.0 GOEXPERIMENT= GOFIPS140=off \
CGO_ENABLED=1 CGO_CFLAGS=-O2 CGO_CPPFLAGS= CGO_CXXFLAGS= CGO_LDFLAGS= CC=... \
go build -mod=vendor -trimpath -buildmode=c-shared \
  -ldflags "-s -w -buildid= -X main.version=VERSION -linkmode=external
            '-extldflags=-Wl,--build-id=none -Wl,-z,max-page-size=16384 -Wl,-soname,libbok.so
             -Wl,--version-script=PROJECT/cmd/libbok/exports.map'" \
  -o DIR/libbok.so ./cmd/libbok
```

`exports.map` leaves only the functions `bok_*` visible. Go would also export about 70 internal
ones, among them `fatalf` and `threadentry`, which could collide with other libraries of the
process. With this option, too, two builds in different directories are identical.

The header that Go writes next to the library is deleted, and `cmd/libbok/bok.h` is copied.
`GO_LDFLAGS` does not apply here, because it could break the reproducibility. The other
variables are set for the same reason: settings of the user could change the result or the
processor that it needs.

`make android NDK=/path/to/ndk [ABIS="arm64-v8a armeabi-v7a x86_64 x86"]`

| ABI | `GOOS=android` with | Compiler in `NDK/toolchains/llvm/prebuilt/HOST/bin/` |
|---|---|---|
| `arm64-v8a` | `GOARCH=arm64` | `aarch64-linux-android26-clang` |
| `armeabi-v7a` | `GOARCH=arm GOARM=7` | `armv7a-linux-androideabi26-clang` |
| `x86_64` | `GOARCH=amd64` | `x86_64-linux-android26-clang` |
| `x86` | `GOARCH=386` | `i686-linux-android26-clang` |

`HOST` is the only directory in `prebuilt/`. The API level 26 is part of the compiler name.

Result:

```
build/android/ABI/libbok.so
build/android/bok.h
build/android/LICENCES.txt
```

- `build/android/` is deleted first, so that it never contains results of an earlier run.
- **Errors before anything is built:** `android: set NDK to the directory of the Android NDK` if
  `NDK` is empty or not a directory, `android: unknown ABI NAME`, and `android: no compiler for
  ABI in NDK`. No other target needs or looks for an NDK.
- **Alignment.** For `arm64-v8a` and `x86_64`, `llvm-readelf -lW` from the NDK must show an
  alignment of at least 0x4000 for every `LOAD` segment. Otherwise the target fails and
  deletes the library. The flag is set for all ABIs, because it does no harm on the others.
- **Licences.** `debian/check-copyright` runs on the built libraries. It reads the linked modules
  from the file and fails if `debian/copyright` does not cover one of them. `LICENCES.txt` is
  `debian/copyright`, followed by the full text of the Apache licence 2.0 from the `LICENSE`
  of a vendored module, because `debian/copyright` only refers to it. It may name modules
  that are not in the library.
- **Without network and git.** Only `vendor/` and the NDK are needed. The version comes from
  `BOK_VERSION`, with the rules and the default of all other targets.
- **Reproducible.** The same source, `BOK_VERSION`, Go and NDK give the same bytes in every
  directory.
- `go mod vendor` includes the files for all systems, so `vendor/` is complete for Android.

## 7. Platforms

| System | This version |
|---|---|
| Linux amd64, arm64 | supported and tested on amd64, Debian package |
| Linux, other architectures | builds from source |
| Windows amd64, arm64 | builds, not tested. Console program, needs `wintun.dll`. No reload signal, use `bok ctl reload`. The permissions of the key file are not checked |
| macOS, FreeBSD | builds, not tested. No service files |
| Android 8 (API 26) and newer | library for four ABIs. The build and the use on Android are tested by the developers of the app, not here |
| Library on Linux | for tests, amd64 |
| `bok enroll`, `bok network-code`, `bok invite` | for Linux. They have to compile for the other systems and are not tested there |
| iOS | not supported |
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

**node**

- each row of the table in section 5.9: both sides of each limit, at the start and in a reload.
  In the reload the node keeps running, the reload counts as failed, and the previous value is
  in `c.Settings`, also if the option was missing before
- the largest accepted values start a node
- a panic while the sockets are wrapped, and one in `Start`: device and sockets are closed
- the output of the program is unchanged, shown by its existing tests

**libbok**, as Go tests without cgo. A device made for the tests replaces the tun device through
an unexported field

- each cell of the table in section 12.4
- stop during the start, with a device factory that waits until the test lets it continue
- the descriptor is closed exactly once in each case of section 12.5. A test replaces the
  number by another file directly after the call and checks that it stays open
- each code of `Check`, each row of the tables in sections 12.6 and 12.7
- the log cases in section 12.9
- 20 starts and stops, and 20 checks, without more goroutines or descriptors
- planted keys of all kinds in every option and argument: none appears in a result or log
- a literal key `"<<"` at the top level, in `lighthouse` and in `tun`, with removed sections and
  refused values in it, has no effect at the start and in a reload
- the log descriptor: a line after the end of the node, with the number already in use for
  another file
- two runs directly after each other with waiting threads of the first one
- everything with the race detector

**cmd/libbok** has no tests of its own. The independent suite loads the library with Python's
`ctypes`, and a small C program is compiled with `-Wall -Wextra -Werror` against `bok.h`.

**enroll**

- the vectors from section 13.10, and a round trip for certificates of both versions
- each limit in sections 13.2 to 13.6 on both sides
- each row of the table in section 13.5, with content that is correct except for this one point,
  and the order of the checks where two points are wrong
- each changed bit and each truncation of a request and a reply is refused, or gives another
  code
- the signature of a reply as a certificate signature and the reverse, for both versions
- a certificate with additional bytes behind its fields is refused
- a change of the CA by the steps of A 7.2, and the second step without the first, which is
  refused
- names: each rule in section 13.6
- no error text contains input
- fuzz targets `FuzzRequest`, `FuzzReply` and `FuzzState` for the texts, `FuzzName` for names,
  and `FuzzContent` for the plaintext behind the decryption. What is accepted gives the same
  bytes when written again. `FuzzContent` must not encrypt, because random numbers in the target
  make the fuzzer stall

**bok enroll**

- each row of the table of errors in section 13.7. No reply is written in any of these cases
- the dialogue with a pseudo terminal: code in lower case with spaces, three wrong codes, empty
  answer, passphrase right and wrong, request from a pipe at the same time
- two attacks with a message that contains more than the request: behind the request the code
  of the attacker, and behind it empty lines and a shell command. As a file and as a pipe they
  are an error. Pasted at the question, once and three times, the code is not accepted and the
  shell executes nothing. With `-` on a terminal, the program ends with its error
- after a wrong code, the expected one appears nowhere in the output
- the files have mode 0600, and existing files are not changed. With `-cert`, an existing
  `FILE.crt` does not matter and none is written
- the QR code, read back from the printed characters, for both levels, and the message for a
  small window. The code of the network follows and fits into the window as well
- `bok network-code` with one and several CAs, and each of its errors. In a window, a long name of a
  CA cannot look like the line with the code
- a name with characters outside ASCII is printed in both forms

**bok invite**: section 14.7.

**Enrolment and invitations in libbok**: the three functions with each code, `known` in both cases,
during a running node, and with planted keys.

The independent suite tests the enrolment as follows. Its Python implementation of the formats
is written from section 13 alone:

| Test | Expected |
|---|---|
| request of the library opened by the Python implementation, and reply of that implementation opened by the library | same hash, codes and content |
| reply of `bok enroll` opened by the Python implementation | signature and content correct |
| complete procedure with program and library, then a tunnel to a lighthouse | works |
| renewal with an existing and with a new node key, change of the network keys, reply with `-cert` | works, no new certificate in the last case |
| attacker with his own CA of the same name, with and without `known_ca` | `other_ca`, or `known` false and a different `ca_check` |
| replies exchanged between two phones, old reply for a new request, signed content encrypted again for another phone | `other_device` |
| request exchanged on the way, code of the phone typed | exit code 1, no files |
| the two messages with more than a request, in a real shell | code not accepted, nothing executed |
| signature of a reply in a certificate, checked by a real node | no tunnel |
| corrected second reply for one request | opens, `created` is later |
| reply with 10 MB, random texts, all prefixes of a valid text | an error within a second, no growth of the memory |
| planted keys in template, key file and state | in no output of program or library, except in the results |
| change of the CA by the steps of A 7.2 | tunnels work after each step |
| lost phone by the steps of A 7.2 | the tunnel is closed and does not return, the old key gets no answer after the last step |

## 9. Deviations and additions

Differences from ARCHITECTURE.md:

1. The start check applies always and not only for 120 seconds (section 3.6). It closes a
   gap of one second at the end of the period and is simpler. Nothing else changes.
2. Nonces are kept for 241 instead of 240 seconds (section 3.7), for the same reason.
3. Small globally reachable ranges inside 192.0.0.0/24 and 2001::/23 count as not routable
   (section 3.7).

Additions where ARCHITECTURE.md is silent:

4. A key file that others can write to is rejected, not only one that they can read.
5. `public_addrs` rejects unspecified and multicast addresses, zones and port 0.
6. Malformed but authenticated packets count as foreign.
7. Default paths for the configuration and for control sockets other than on Linux.
8. The output of `bok-status` (section 5.6). `bok ctl` alone prints the help, as in Nebula.
9. Clock steps are noticed with the next authenticated packet, from 2 seconds on.
10. Values of options never appear in errors.

Additions for the library:

11. The library refuses host names in `listen.host` and `lighthouse.advertise_addrs`, because
    Nebula resolves them during the start without a time limit, and `bok_stop` would have to
    wait (section 12.7).
12. The library refuses a `tun.mtu` below 576, which Android would not accept or could not use.
13. The library sets `routines` to 1, since a given tun descriptor is a single queue.
14. A reload in the library is checked completely before it is applied. In the program,
    the parts of a broken configuration that are valid still apply, as before.
15. Log lines that cannot be written at once are dropped and counted.

Additions for the enrolment:

16. The administrator types the code of the phone, and `bok enroll` compares it. It never
    shows the expected code.
17. The codes are calculated with a slow hash (section 13.4).
18. `bok_enroll_open` requires `known_ca` for a request with an existing node key.
19. A new certificate is valid from 5 minutes before its creation, and for one year by
    default. `bok-cert` uses the end of the CA instead. The value is a single constant and can
    still change.
20. `bok enroll` accepts a request only from a file or a pipe (section 13.7).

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
| library, values that end a node | 5.9, 8, 12 |
| enrolment, change of the CA, lost phone | 8, 13 |
| invitations | 14.7 |

Library, by the points of the request from the app:

| Point | Here |
|---|---|
| 1 functions, threads, one node, any number of starts | 12.1 to 12.4 |
| 1 tun descriptor closed exactly once, non-blocking | 12.5 |
| 1 expected errors do not end the process | 5.9, 12.8 |
| 2 configuration and keys from memory, `key_file` | 1.4, 12.6, 12.7 |
| 2 certificates separate from the configuration | 12.6 |
| 3 no secrets in output | 4.4, 12.9, 12.10 |
| 4 only the VPN socket, no files | 12.7 |
| 5 clock during sleep | 1.3, 3.6 |
| 6 build, alignment, reproducibility, licences | 6.3 |
| 7 releases, stable interface | A 8, 12.2 |

| ARCHITECTURE.md | Requirement | Here |
|---|---|---|
| 2.2 (9) | shared implementation | 1.1, 1.5 |
| 5.6 | sleep, repeated starts | 3.6, 12.4 |
| 5.9 | hidden secrets, refused values | 4.4, 5.9 |
| 7.1 | library | 6.3, 12 |
| 2.2 (10) | joining without trust in the channel | 13 |
| 7.2 | enrolment | 13 |
| 7.3 | invitations | 14 |

Enrolment, by the points of the request from the app:

| Point | Here |
|---|---|
| E1 private key stays on the phone, existing key possible | 13.3, 13.8, 13.9 |
| E2 reply encrypted for this phone, separate key pair | 13.3, 13.5 |
| E3 replaced request noticed, code over everything with enough length | 13.3, 13.4, 13.7 |
| E3 reply signed by the CA, code of the CA, only known CAs later | 13.4, 13.5, 13.9 |
| E3 no confusion with the signature of a certificate | 13.5 |
| E4 size, QR code, file if too large | 13.2, 13.7 |
| E5 one line with prefix and version, line breaks ignored | 13.2 |
| Q11 functions | 13.9 |
| Q16 invitations | 14 |
| Q12 format, encryption, signature, codes | 13.2 to 13.6 |
| Q13 command, template, passphrase, existing certificate | 13.7 |
| lost phone | A 7.2 |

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

Done for the library with Go 1.27.5 on Linux amd64. A prototype of sections 1.6 and 12 was
loaded with Python's `ctypes` in a network namespace with a real tun device:

| Question | Result |
|---|---|
| Which options end a node? | 2640 runs with 55 options and sections and 24 kinds of values, and 520 runs with extreme numbers, each at the start and in a reload. The table in section 5.9 contains all that failed. The two counters need a tunnel and were tested with one |
| Are the limits right? | The largest allowed values start and use less than 150 MB. `lighthouse.interval` fails from 9223372037 on |
| Do 20 starts and stops leave something behind? | No descriptors, 1 goroutine as after the first, no entries in the global metrics registry after clearing it. A stop took 0.03 s |
| Is the descriptor closed after a failed start? | Yes, for errors in YAML, `bok` section, certificates, lighthouse, routes, port in use, invalid log descriptor, and for a start while another node runs |
| Stop during the start? | 60 attempts with different delays: no hang, descriptor always closed |
| Blocking descriptor? | Made non-blocking by the library, the stop took 0.02 s |
| Does the reason of a fatal error stay available? | Yes. The tun device was deleted, and two later calls of `bok_wait` returned the reason |
| Closed, full and unread log? | The node continued in all three cases. 50 calls with a full pipe took 2 ms |
| Checks and reloads beside a running node? | 80 checks from 4 threads did not disturb it. A reload with an unchanged configuration succeeded, one with a broken `bok` section was refused, and one with a broken route was reported as failed |
| Signals? | Python's handlers for SIGHUP, SIGTERM and SIGUSR1 were called, the node kept running |
| Panics? | Recovered in the call. In a goroutine it ends the process with SIGABRT |
| Does the compiler compare `bok.h` with the Go functions? | Yes, a different type in the header stops the build |
| Reproducible? | Two builds in different directories and with separate caches were identical |
| Alignment? | With the flag, all segments have 0x4000 |
| Are the linked modules known? | `debian/check-copyright` accepts the library. For android/arm64, Go lists the same modules as for Linux without `gvisor.dev/gvisor` |
| `CLOCK_BOOTTIME`? | Works with the 64-bit and the 32-bit system call. `test/net/lib/clock.py` changes only `CLOCK_REALTIME` and still works. It can simulate sleep if its filter also answers clock number 7 |

Not possible here: a build with the NDK, 32-bit cgo, everything on Android, and sleep.

Done for the enrolment with Go 1.27.5 on Linux amd64 and a prototype of section 13:

| Question | Result |
|---|---|
| Do two implementations agree? | Yes. Go opens the reply of the Python program and calculates the same hash, codes and state. Python opens and verifies a reply of Go |
| Is the signature of a reply valid for a certificate, or the reverse? | No, for versions 1 and 2. Also not when the bytes of a real certificate are signed with the context. The text in front of the context form is not a valid point |
| Replaced, exchanged, old and forwarded replies? | Refused with the codes in section 13.5. Without `known_ca`, a reply of an attacker with a CA of the same name opens, and only `ca_check` differs |
| Changed bits? | All of about 6700 changed bits of a reply are refused. Each changed bit of a request is refused or gives another hash |
| Additional bytes in certificates? | Nebula accepts them behind the fields of version 2 with an unchanged fingerprint. The comparison with `Marshal` refuses them |
| Public keys of low order? | HPKE refuses them |
| Large and random input? | 10 MB are refused in 6 ms. The largest texts take about 12 ms, most of it for the code. 47532 damaged contents: none accepted, no panic, at most 15 ms. 1.1 million runs of the fuzzer each for the content and for requests: no finding |
| Is compression worth it? | 1150 characters become 962, and a configuration with comments of 1294 bytes 1607 instead of 2434. Not used, see A 9 |
| Can the QR code be read? | A decoder read the printed characters of 102 to 2014 characters of text, both levels, from a drawn image. Not tested with a camera |
| Can the template be checked without the private key of the phone? | Yes, with a temporary CA in Nebula's test mode. A wrong firewall rule was found. A lighthouse outside the network of the certificate was not reported |
| Can a message with more than a request do harm? | Not with the rules in section 13.7. The two messages of section 8 were tried in a shell in a pseudo terminal, as file, as pipe, and pasted at the question. Without these rules, both attacks worked |
| Do replies and network keys behave as described in A 7.2? | Two nodes, one of which had only the old key while the other already sent with the new one, did not reach each other, also not through a relay. Both reached the nodes that knew both keys |
| Size and modules? | 200 KB more for `bok`. `debian/check-copyright` accepts the result without a change |
| Other systems? | The package passes `go vet` for windows/amd64, darwin/arm64, freebsd/amd64, android/arm64 and linux/arm |

Not possible at that time: the check of the template with `Library.Check`, which did not exist
yet. Not possible here: everything on a phone.

## 12. Library

### 12.1 Header

This is the content of `cmd/libbok/bok.h`:

```c
/* Bok as a library. See section 12 of doc/DESIGN.md.
 *
 * Texts are UTF-8 and end with a zero byte. Arguments are only read during the call. Each
 * returned text belongs to the caller, who releases it with bok_free.
 *
 * All functions may be called from any thread. bok_start, bok_stop, bok_check, bok_reload,
 * bok_enroll_request, bok_enroll_open and bok_invite_open take noticeable time, and bok_wait
 * blocks until the node ends, so none of them belongs on a user interface thread. */
#ifndef BOK_H
#define BOK_H

#define BOK_INTERFACE 1

#ifdef __cplusplus
extern "C" {
#endif

/* Versions of Bok, Nebula and this interface as JSON. */
char *bok_version(void);

/* Checks a configuration without starting it. Returns JSON. keys is the content of a key
 * file. pki is NULL or JSON with the PEM texts "ca", "cert" and "key", which replace the
 * options of the same name. */
char *bok_check(const char *config, const char *keys, const char *pki);

/* Starts a node. Returns NULL when it runs, otherwise an error text. tun_fd belongs to
 * the library from this call on, also after an error. log_fd stays with the caller, -1
 * means no log. */
char *bok_start(const char *config, const char *keys, const char *pki, int tun_fd, int log_fd);

/* Waits for the end of the node that is starting, running or stopping now. Without one it
 * returns at once. Returns the reason if this node, or without one the node started last,
 * has ended because of an error, otherwise NULL. */
char *bok_wait(void);

/* Stops the node. Returns when everything is closed. Harmless at any time. */
void bok_stop(void);

/* To be called after a change of the network. Harmless without a node. */
void bok_rebind(void);

/* Replaces the configuration of the running node. Returns NULL on success, otherwise an
 * error text. A refused configuration changes nothing. */
char *bok_reload(const char *config, const char *keys, const char *pki);

/* State of the node as JSON. */
char *bok_status(void);

/* A new network key, one line. */
char *bok_generate_network_key(void);

/* A new key pair for a node as JSON. */
char *bok_generate_node_keys(void);

/* Creates a request to join a network or to renew a certificate. node_key is the PEM text of
 * an existing private key, or NULL for a new one. Returns JSON. Its field "state" contains
 * private keys. */
char *bok_enroll_request(const char *name, const char *node_key);

/* Opens the reply to a request. known_ca contains the CA certificates of the network as PEM.
 * NULL means that the network is new. The field "known" is then false, and the result must
 * not be trusted before the user has compared "ca_check" with the administrator. Returns
 * JSON with private keys. */
char *bok_enroll_open(const char *state, const char *reply, const char *known_ca);

/* Opens an invitation to join a network. scanned is 1 if the text comes directly from the
 * camera, otherwise 0, and it must be encrypted then. password is NULL if there is none.
 * known_ca as for bok_enroll_open. Returns JSON with private keys. */
char *bok_invite_open(const char *invitation, int scanned, const char *password, const char *known_ca);

/* Releases a returned text. NULL is allowed. */
void bok_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
```

A NULL argument counts as an empty text. An empty `pki` counts as NULL.

`cmd/libbok/main.go` includes this header and declares `typedef const char bok_text;` in its
cgo comment. Exported parameters have the type `*C.bok_text`, results `*C.char`. The C
compiler then sees both declarations and refuses the build if they differ.

Java's `NewStringUTF` expects a modified form of UTF-8. Callers through JNI should create a
byte array and convert it with `UTF_8`.

### 12.2 Version of the interface

`BOK_INTERFACE` and the field `interface` in `bok_version` change if a function disappears,
its signature or meaning changes, a JSON field is removed or changes its type or meaning, a code
of `bok_check` changes its meaning, or a counter of section 3.9 is renamed or removed. They do
not change for new functions, new JSON fields, new codes, new counters and changed texts. The
codes of `bok_enroll_request`, `bok_enroll_open` and `bok_invite_open` follow the same rule as
those of `bok_check`. The version of the enrolment formats is independent of this number. Callers
ignore unknown fields and treat unknown codes like `internal`.

### 12.3 Results

All JSON results are objects in one line. Lists are never `null`.

**bok_version**

```json
{"bok": "0.2.0", "nebula": "1.12.0", "interface": 1, "enroll": 1, "invite": 1}
```

`enroll` is the version of the formats in section 13. If it is missing, the library has no
enrolment. `invite` says the same about section 14.

**bok_check**, valid configuration:

```json
{
  "certificate": {"name": "phone", "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z"},
  "networks": ["10.20.30.7/24"],
  "unsafe_routes": [{"route": "192.0.2.0/24"}],
  "mtu": 1300,
  "dns": {"servers": ["10.20.30.1"], "search_domains": ["example.com"], "match_domains": ["example.com"]},
  "warnings": ["bok.key_file is ignored, the keys are passed separately"]
}
```

otherwise:

```json
{"code": "keys", "error": "keys: line 2: not a bok1 key"}
```

- `networks` are address and prefix length of the node, from the certificate that Nebula uses
  for them: version 2 if there is one, otherwise version 1. `certificate` describes the same
  one. Times are UTC in RFC 3339 form.
- `unsafe_routes` contains only entries without `install: false`, as addresses of networks:
  bits behind the prefix length are cleared, because Android refuses them.
- `mtu` is `tun.mtu`, by default 1300, and at most 8937 as in Nebula.
- `dns` is `null` if the section is missing or `dns.enabled` is not true. The lists have the
  meaning of Nebula's options, including the default of `match_domains`.
- `warnings` contains those of sections 5.7 and 12.7 as texts.

| `code` | Error |
|---|---|
| `config` | YAML, `bok` section, refused values, sections 5.9 and 12.7, and any other error of Nebula |
| `keys` | the network keys |
| `ca`, `cert`, `key` | the option is missing, not a PEM text, or unusable. `cert` also if no CA signed it or it is on the block list, `key` also if it does not belong to the certificate |
| `cert_expired` | the certificate or the CA that signed it has expired |
| `cert_not_yet_valid` | one of them is not valid yet |
| `internal` | `pki` is not the expected JSON, or a panic |

**bok_status**

```json
{
  "state": "running",
  "reason": null,
  "restart_required": false,
  "log_dropped": 0,
  "bok": {"version": "0.2.0 (nebula 1.12.0)", "keys": [], "public_addrs": [], "counters": {}},
  "peers": [
    {"name": "lighthouse", "vpn_addrs": ["10.20.30.1"], "remote": "203.0.113.10:23817", "relays": [], "pending": false, "lighthouse": true},
    {"name": null, "vpn_addrs": ["10.20.30.2"], "remote": null, "relays": ["10.20.30.1"], "pending": true, "lighthouse": false}
  ]
}
```

- `state` is `stopped`, `starting`, `running` or `stopping`.
- `reason` is the text that `bok_wait` would return now if `state` is `stopped`, otherwise null.
- `restart_required` is true if a reload changed an option that Nebula applies only at the
  start, or if `tun.mtu`, the routes to install or `dns` now differ from those at the start,
  because the app has to create a new tun device for them. These three become false again if a
  reload restores the old values. An option of Nebula stays reported until the next start.
- `log_dropped` counts the log lines that were lost since the start. It stays readable after the
  end of the node.
- `bok` is the result of `bok-status -json` (section 5.6), shortened here, or null if `state` is
  not `running`.
- `peers` is empty if `state` is not `running`. It contains the tunnels, then with `pending` true
  the handshakes in progress, each sorted by the first VPN address as a number, so that
  10.20.30.2 comes before 10.20.30.10. The same peer can appear in
  both groups. A tunnel under several addresses appears once.
- `name` comes from the certificate and is null while the handshake is in progress. `remote` is
  null without a direct address. `relays` are the relays through which the peer is reached.
  `lighthouse` is true if one of the addresses is in `lighthouse.hosts`.

**bok_generate_network_key** returns the same line as `bok keygen`, without a line break.

**bok_generate_node_keys** returns a pair for Curve25519, the default of `bok-cert`:

```json
{"private_key": "-----BEGIN NEBULA X25519 PRIVATE KEY-----\n...", "public_key": "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n..."}
```

`public_key` is the input for `bok-cert sign -in-pub`. A network whose CA uses P256 needs keys
made with `bok-cert keygen`.

### 12.4 States

| Function | No node | Starting | Running | Stopping |
|---|---|---|---|---|
| `bok_start` | starts | error | error | error |
| `bok_stop` | returns at once | the start is undone, returns afterwards | stops | waits for the end |
| `bok_wait` | returns the last result at once | waits | waits | waits |
| `bok_reload` | error | error | reloads | error |
| `bok_rebind` | nothing | nothing | calls `RebindUDPServer` | nothing |
| `bok_status` | `stopped` | `starting` | `running` | `stopping` |

`bok_version`, `bok_check`, `bok_generate_*`, `bok_enroll_*`, `bok_invite_open` and `bok_free` do
not depend on the state.
`bok_check` can run beside a node, and does not affect it.

- **Result of bok_wait.** A new start clears it. A node that ends by itself sets it to the
  reason, and it stays until the next `bok_start` that is not refused because of the state.
  After a normal stop, a failed start and a start that was stopped, it is NULL.
- **Stop during the start.** Nebula's start cannot be interrupted. `bok_stop` leaves a mark and
  waits. When Nebula has started, the node is stopped at once, and `bok_start` returns
  `stopped during the start`. If the start fails anyway, it returns its own error.
- **A node that ends by itself** closes everything without a call. The state is then `stopped`.
  The app does not need to call `bok_stop`, but may.
- **Two calls of bok_stop** at the same time both return after the end.
- **Reload and end** exclude each other. `bok_stop` sets the state to `stopping` and then waits
  for a reload in progress, and so does a node that ends by itself, before the descriptors of
  the library are closed. A callback of Nebula could otherwise use a closed descriptor.
  Reloads run one after the other, and each checks the state again when its turn comes.
- **Overlapping runs.** `bok_wait` and `bok_stop` belong to the run that is current when they are
  called. They return at its end, `bok_wait` with its result, even if another run has already
  begun, and never act on that one. The state is `stopped` before they return.
- **Duration.** A start does no network access that could block it (section 12.7). A stop waits up
  to 5 seconds for Nebula's readers, normally far below one second.

Texts: `a node is already running` for a start in any state but the first, `no node is running`
for a reload in any state but `running`, `stopped during the start`.

Implementation: one mutex protects the state and a pointer to the current run. A run has a
channel that is closed when everything is closed. No lock is held while Nebula works, except
the one between reload and stop.

### 12.5 Descriptors

**tun_fd** is owned by the library from the call on. In this order:

| Stage | Who closes it on an error |
|---|---|
| refused because of the state | the library |
| `tun_fd` invalid: `tun descriptor: bad file descriptor` | nobody, there is nothing to close |
| log descriptor, checks, Nebula's start up to the device | the library |
| Nebula's device factory was called | Nebula, in the factory, in `nebula.Main`, in `Control.Start` or at the end of the node |

The factory of the library notes that it was called and then calls
`overlay.NewFdDeviceFromConfig`. If `nebula.Main` returns without this note, the library
closes the descriptor.

Before anything else, the library makes the descriptor non-blocking. Go could not interrupt
a read from a blocking one, and the stop would hang on Android. The library does not check that
it is a tun device. With another kind of descriptor, the start or the node fails with an error.
On Linux, which is only used for tests, Nebula expects that the device is called `tun0`.

The app must not use, duplicate or close `tun_fd` after the call. On Android it passes the result
of `ParcelFileDescriptor.detachFd()`.

**log_fd** is duplicated with `F_DUPFD_CLOEXEC`, and only the duplicate is used and closed. An
invalid one is an error, `log descriptor: bad file descriptor`. Every negative number means no
log.

### 12.6 Configuration, keys and certificates

`Check`, `Start` and `Reload` begin with the same steps. The first error ends them:

1. `pki`: a JSON object whose fields `ca`, `cert` and `key` are texts. A missing field and `null`
   change nothing. Everything else, also an unknown field, is the error
   `pki: not a JSON object with the texts ca, cert and key`. The message of the JSON decoder is
   not used, because it can quote the input.
2. The text is parsed into `yaml.Node` and checked against the limits of section 12.7, before
   anything else reads it. A syntax error is left to the next step. Then `ParseSection`, then
   `config.C.LoadString` into a new `config.C`. Errors have the form
   of section 4.4 with `config` instead of the file: `config:7: bok.junk: must be a mapping`,
   `no bok section in config`, also for an empty text.
3. The options from `pki` are set. Misplaced keys are hidden (section 4.4). Sections are removed
   and values checked as in section 12.7. Then `CheckValues`, then the limits for values in
   section 12.7.
4. `ParseKeys`. Errors have the form `keys: line 2: not a bok1 key`, otherwise as for a key file.
5. The certificates, in the order `ca`, `cert`, `key`. Each option must be a text that contains
   `-----BEGIN`, which is the condition by which Nebula distinguishes a PEM text from a file
   name. Otherwise the error is `pki.ca: must be a PEM text, not a file`, and for a missing or
   empty one `pki.ca: missing`. This rules out that Nebula opens a file or uses `pkcs11:`.
   Then they are read with Nebula's package `cert`, by the rules of `pki.go`: the CA pool, the
   certificate with `VerifyCertificate` against the pool and the block list, the private key
   with `VerifyPrivateKey`. If there are certificates of both versions, both are checked.
6. `tun.unsafe_routes` and `tun.routes`: a device from `overlay.NewFdDeviceFromConfig` with an
   eventfd, which needs no access to files, is created and closed. Nebula checks the routes there
   and nowhere else before the start. The routes for the result are then read from the checked
   list.

`Check` and `Reload` then call `nebula.Main` in test mode with a logger that discards
everything, because Nebula logs the complete configuration there. For `Check`, this
configuration still contains the `dns` section, so that Nebula checks it. In both cases, host
names in `static_host_map` are replaced by an address with the same port. Nebula would look them up
otherwise, and the author of a configuration could find out who examines it.

The checked settings are used as they are and never written as text again. YAML does not
survive this: a quoted key `"<<"` is ordinary text at first, is written without quotes, and
becomes a merge key that brings removed sections back. `Start` assigns the checked settings to
`config.C.Settings` before `node.New`. `Reload` calls `ReloadConfigString("{}")`, and the first
callback of `node` calls `Prepare`, which replaces `c.Settings` by the checked settings before
any other callback runs. The original text is never given to Nebula.

`Reload` hands the new settings of Bok to the node through `Options.Load`. If Nebula still
reports a problem, the result is `the configuration was only partly applied, see the log`. This
also happens if `lighthouse.advertise_addrs` changes to an address inside the VPN, or
`relay.relays` or `preferred_ranges` to an invalid entry: Nebula ignores such an entry, at the
start with a warning only, but in a reload as a problem. If
an option needs a restart, the result is NULL and `restart_required` becomes true. Nothing
is remembered from earlier calls, so every reload needs all three texts.

### 12.7 Sections in the library

Removed before Nebula sees the configuration, at the start and in every reload. Their content
is not checked, except for `dns`:

| Option | Warning |
|---|---|
| `sshd`, `stats`, `local_api` | `NAME is ignored in the library`, if present and not null |
| `lighthouse.serve_dns`, `lighthouse.dns` | `lighthouse.serve_dns is ignored in the library`, if true |
| `tun.disabled` | `tun.disabled is ignored in the library`, if true |
| `routines`, `tun.routines`, `listen.routines` | `NAME is ignored, the library uses one routine`, if above 1 |
| `dns` | none, it is part of the result of `bok_check` |
| `bok.key_file` | `bok.key_file is ignored, the keys are passed separately`, if present. Its value is not checked |

Errors in addition to those of the program, all with the code `config`:

| Text | Reason |
|---|---|
| `listen.host: must be an address, not a name` | Nebula resolves it during the start without a time limit |
| `lighthouse.advertise_addrs: entry N is not address:port` | the same, also in a reload |
| `tun.mtu: must be at least 576` | |

`listen.host` may have the value `[::]`, as in Nebula. Names in `static_host_map` are allowed with
the warning of section 5.7. The running node resolves them in the background, a check does not.

**Limits.** A configuration can come from somebody else, and a small text can cost gigabytes or
minutes: YAML aliases stand for copies, the decoder compares all names of a mapping with each
other, and Nebula writes the whole configuration as text to check it. The library therefore
refuses, with the code `config` unless noted:

| Text | Reason |
|---|---|
| `config: larger than 1 MiB` | |
| `config: larger than 4 MiB when its aliases are expanded` | 80 KB with many aliases took 1.4 GB |
| `config:LINE: more than 4096 names in one section` | the time grows with the square |
| `config: too many names in all sections together` | the same |
| `config:LINE: more than 32 levels` | the innermost value counts as a level, so 31 sections fit into each other |
| `config:LINE: NAME: repeats the name in line N` | the decoder writes a line for each pair. Without `NAME: ` if it could be a key. Comes before errors in the `bok` section |
| `firewall: the port ranges of all rules contain more than 65536 ports, use "any"` | Nebula keeps an entry of 0.7 to 2 KB for each port. Both directions count together, and a rule with `ca_name` and `ca_sha` counts twice |
| `firewall: more than 1024 rules` | the time grows with the square |
| `lighthouse.local_allow_list.interfaces: more than 64 expressions` | |
| `lighthouse.local_allow_list.interfaces: an expression has more than 256 characters` | a compiled expression can be 20000 times as long as its text |
| `lighthouse.local_allow_list.interfaces: an expression contains "{", "\p" or "\P"` | the same |
| `static_host_map: more than 64 addresses for one host` | each attempt of a handshake goes to all of them |
| `static_host_map: more than 256 addresses in total` | many hosts could share the address of a victim. Each name counts as one |
| `static_host_map: more than 32 host names` | each one is looked up at the interval `static_map.cadence` and can yield 8 addresses (section 6.1) |
| `lighthouse.hosts: more than 16 entries` | the node contacts them without being asked |
| `relay.relays: more than 16 entries` | |
| `static_map.cadence: must be at least 10s` | only with host names |
| `handshakes.try_interval: must be at least 100ms` | runs all the time. This is Nebula's default |
| `handshakes.retries: must not be above 100` | each one is sent to all addresses, with junk |
| `firewall.conntrack.routine_cache_timeout: must be 0 or at least 100ms` | the same |
| `OPTION: must be at least 1s` | `firewall.conntrack.tcp_timeout`, `udp_timeout`, `default_timeout`, `timers.requery_wait_duration` |
| `OPTION: must be between 0 and 1m` | `punchy.delay`, `punchy.respond_delay` |
| `OPTION: must be at least 10` | `counters.try_promote`, `counters.requery_every_packets` |
| `pki: larger than 1 MiB` | code `internal` |

These limits reduce the flooding of others, but do not exclude it. The worst configuration that we
found sent 7 to 8 MB towards a single address in the first 4 seconds and at most 0.4 MB/s on
average over 35 seconds, with the largest junk. Without limits it was 86 MB in 4 seconds.

These checks of values come after those of section 5.9, whose texts apply to zero and negative
values. The program has no such limits, because its configuration comes from the administrator.

With these rules the library opens the VPN socket, short-lived sockets for the list of local
addresses and for DNS queries, and no listener. It writes no files. `logging` applies as in the
program. All other sections stay as they are, also `lighthouse.am_lighthouse` and
`relay.am_relay`.

**Names on Android.** Go uses the resolver of the system there. A query cannot be interrupted, so
a goroutine can remain for a few seconds after a stop if `static_host_map` contains names.

### 12.8 Panics, signals, process

- Every method of `Library` catches panics of its own goroutine. The error is
  `internal error: TEXT`, for `Check` with the code `internal`. A start that panics leaves the
  state `stopped`, and `node.Create` has closed what was open. After a panic in a reload, the
  node continues with an unknown part of the new configuration. The app should stop it.
  The functions that return JSON return `{"code": "internal", "error": "..."}`, and
  `bok_generate_network_key` returns NULL, so that nobody takes the text for a key.
- A panic in another goroutine ends the process with SIGABRT, after Go has written its text to
  the standard error output or, on Android, to the system log. This text does not pass
  `Clean`. The same applies to fatal errors of the Go runtime, such as a lack of memory.
- The library never calls `os.Exit`, and no package of Nebula that it uses does.
- It registers no signal handler and never calls `Control.ShutdownBlock`. Nebula's handler for
  SIGHUP is not installed, because the configuration does not come from a file. The Go runtime
  installs its own handlers when the library is loaded, and passes on what is not its own.
- The library cannot be unloaded, and a process must not call `fork` without `exec` after
  loading it. Both are limits of Go.

### 12.9 Log

The log has the format of the program (`logging.level`, `logging.format`) and also contains the
text of a failed start. Each line passes `Clean`. A line longer than 64 KiB is cut and ends with
` [...]`, because the filter would hold up the node. Writing must never block, because every
goroutine of the node may log:

1. Before each write, `poll` with a timeout of 0 asks whether the descriptor accepts data. If
   not, or if it reports an error or a closed reader, the rest of the line is dropped.
2. At most 4096 bytes are written at once. A pipe that reports to be writable has room for
   them, even if it is in blocking mode.
3. Any error of a write drops the rest of the line. The next line is tried again, so a disk that
   was full for a while does no lasting harm.
4. A line of which only a part was written is ended with a line break before the next one.
5. Each line that was dropped as a whole or in part counts in `log_dropped`.
6. One mutex covers `poll`, `write` and closing. Nebula does not wait for all its goroutines at
   the end, so a line can come later. After closing, lines are dropped and the number of the
   descriptor is never used again. Nebula's logger has separate handlers for text and JSON with
   their own locks, which are not enough.

The mode of the descriptor is not changed, because the caller shares it. For a regular file, a
write can still take the time that the storage needs. The library does not limit the size of
the file.

### 12.10 Secrets

- All texts that come from Nebula, from errors and from certificates pass `Clean` one by one,
  before the JSON is built. The finished JSON is not filtered, because this could damage it.
- Such a text has at most 4 KiB. A longer one is cut and ends with ` [...]`. A key at the cut is
  removed as a whole.
- Only these functions return secrets: `bok_generate_network_key`, `bok_generate_node_keys`,
  `bok_enroll_request` in `state`, and `bok_enroll_open` and `bok_invite_open` in `keys` and
  `pki.key`. These values do not pass `Clean`, which would destroy them. The error texts of the
  functions do.
- Status, check and log contain fingerprints, names, addresses and counters, and no text from the
  arguments except names of options and the values that Nebula quotes in its errors.
- Secrets in memory are not wiped. Go copies values, so wiping one copy would only appear to help.

### 12.11 Metrics

Bok's counters are in a new registry for each start, so they begin at 0. Nebula keeps its own in
the global registry, which only grows. The library empties it before each start and after
the end of a node. Nothing in the library reads it.

### 12.12 What the app has to do

- run the library in a process of its own, since a panic ends the process
- `bok_check` needs neither files nor sockets, so it can run in an isolated process
- exclude itself from the VPN. The library does not protect its socket
- create the tun device with the result of `bok_check` and pass it with `detachFd()`
- keep one thread in `bok_wait`, and call `bok_rebind` when the network changes
- limit the size of the log
- pass complete texts to `bok_reload`, also if only the network keys change
- for the enrolment, follow the list in section 13.9, and for invitations the one in section 14.5

## 13. Enrolment

### 13.1 Package and rules

`internal/enroll` contains the formats, the codes and all checks for both ends. It reads no
files, asks no questions, writes no log and keeps nothing. `internal/libbok` and `cmd/bok`
only pass data to it.

```go
package enroll

const FormatVersion = 1

// Error is the only type of error of this package. Text never contains input.
type Error struct{ Code, Text string }

func (e *Error) Error() string

// Request is a valid request. Its fields must not be changed.
type Request struct {
	Name    string
	NodeKey [32]byte // public, X25519
	/* unexported: public encryption key, hash */
}

// NewRequest creates a request. nodeKey is the PEM text of an existing private key, or empty
// for a new one. state contains the private keys.
func NewRequest(name, nodeKey string) (r *Request, state string, err error)
func ParseRequest(text string) (*Request, error)
func (r *Request) Text() string  // bokreq1:...
func (r *Request) Check() string // the code

// Reply is the content of a reply.
type Reply struct {
	Created     time.Time              // whole seconds
	CAs         []cert.Certificate     // 1 to 4
	Cert        cert.Certificate       // its issuer is the signer of the reply
	NetworkKeys [][codec.KeyLen]byte   // 1 to 4, the first one is used for sending
	Config      string
}

// Seal checks the reply like Open, signs it with the key of the issuer of Cert and
// encrypts it for the phone.
func (r *Request) Seal(p *Reply, caKey ed25519.PrivateKey) (string, error)

// Opened is a reply or an invitation that has passed all checks. If Known is false, a reply
// proves nothing before the user has compared CACheck(Signer).
type Opened struct {
	Reply
	Signer  cert.Certificate
	Known   bool   // Signer is in knownCA
	NodeKey string // private, PEM
}

func Open(state, reply, knownCA string) (*Opened, error)

func CACheck(ca cert.Certificate) string
func SameCheck(code, typed string) bool
func ValidName(name string) bool
func DisplayName(name string) string // section 13.6
```

`Seal` and `Open` share the functions that parse and check the content (steps 6 to 8, 10 and 11
in section 13.5). `Seal` runs them on the finished content, so that the program cannot create a
reply that the phone refuses. It checks the node key with the public one from the request.

`Seal` has these errors of its own: `format` with `the reply is too large`, or with
`encryption key of the request: not usable` for a key of low order, and `key` with
`CA key: does not belong to the CA of the certificate`. It drops fractions of a second in
`Created`.

`Reply` has two more methods, `Format` and `MarshalText`, which write a fixed text, so that `fmt`,
`slog` and JSON do not show the network keys. They also apply to `Opened`. They do not help
for a value in an unexported field, so neither is ever printed. The library needs a type of its
own for its JSON result.

The package uses `crypto/hpke`, `crypto/ed25519`, `crypto/ecdh`, `crypto/pbkdf2`,
`crypto/sha256`, `crypto/cipher`, `crypto/rand`, `encoding/base32`, `encoding/base64`,
`encoding/hex` and `encoding/pem` of the standard library, Nebula's package `cert`,
`golang.org/x/crypto/cryptobyte` for reading and writing the fields, and
`golang.org/x/crypto/chacha20poly1305` for the file of an invitation.

### 13.2 Text form

`bokreq1:`, `bokrep1:` or `bokstate1:`, followed by base64url without padding (RFC 4648
section 5). The number is the version of the format. It covers everything in this section,
including algorithms and context texts, and appears in the hash of the request. Request and
reply always have the same version. There are no optional fields and no negotiation.

Decoding, in this order:

1. More than 65536 bytes: `format`. This is checked before anything else.
2. All white space (`unicode.IsSpace`) is removed, wherever it is.
3. The prefix must be the expected word, 1 to 9 digits and a colon. Otherwise `format`. If the
   digits are not exactly `1`: `version`.
4. The rest is decoded in strict mode (`base64.RawURLEncoding.Strict()`), so that unused bits
   must be zero. Padding and every other character: `format`.

A text has exactly one valid binary form, and apart from white space a binary form has exactly
one valid text. `Seal` creates texts of at most 60000 characters, which leaves room for line
breaks. All other limits of size follow from these two. Nothing is compressed.

### 13.3 Request

```
offset  size  content
0       32    public node key, X25519
32      32    public encryption key, X25519
64      1     n, length of the name in bytes, 1 to 253
65      n     name, UTF-8
```

The length must be exactly `65 + n`, neither key may have a low order, and the name must be valid
(section 13.6). Otherwise `format`. With a key of low order, every exchange has a result that
everybody knows.

```
request hash = SHA-256("bok enroll request 1" | request)
```

A phone with a name of 5 letters has a request of 102 characters.

There is no proof that the sender has the private node key. Without it the certificate is
useless, and the code shows from whom the request comes.

### 13.4 Codes

```
code = first 10 bytes of PBKDF2-HMAC-SHA256(value, salt, 65536 iterations)
```

| Code | `value` | `salt` |
|---|---|---|
| request | request hash, 32 bytes | `bok enroll request check 1` |
| CA | fingerprint of the certificate, 32 bytes | `bok enroll ca check 1` |

The 80 bits are written, highest bits first, as 16 characters of the alphabet
`0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford's base32) in four groups with hyphens:
`WFQG-WM6W-TZKC-FPQQ`. I, L, O and U do not occur.

`SameCheck` removes white space and hyphens, converts to upper case, reads O as 0 and I and L
as 1, and compares all 16 characters.

- **Coverage.** The code of the request covers name, both keys and the version. The code of
  the CA covers the fingerprint that Nebula uses, and with it the name, validity, public key
  and signature of the CA certificate. It is not calculated from the transmitted bytes: Nebula
  ignores bytes behind the fields of a version 2 certificate, so an attacker could vary them
  freely.
- **Slow hash.** An attempt costs 131072 calls of the compression function instead of one. For
  all 80 bits this gives 2^97. The code of a CA stays the same for years, and people tend to
  compare the first and last group only. For these 40 bits the plain hash would need about a
  minute on a graphics processor with an assumed 2 * 10^10 hashes per second, PBKDF2 about 80
  days. An attacker who is content with any one of T codes, for example those of many networks,
  needs 2^97/T. One calculation takes 10 ms on an x86-64 processor, and 33 ms with all optional
  processor instructions switched off.

### 13.5 Reply

```
offset  size  content
0       8     first 8 bytes of the request hash
8       32    encapsulated key           \  result of HPKE Seal
40      ...   ciphertext with tag, 16    /
```

HPKE (RFC 9180) in base mode, one message, no additional data:

| Parameter | Value |
|---|---|
| KEM | DHKEM(X25519, HKDF-SHA256), 0x0020 |
| KDF | HKDF-SHA256, 0x0001 |
| AEAD | ChaCha20-Poly1305, 0x0003 |
| `info` | `bok enroll reply 1`, followed by the 32 bytes of the request hash |

In Go: `hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)`. It fails
for a public key of low order.

Plaintext, all integers big endian:

```
size  content
32    request hash
4     time of creation, Unix time in seconds
1     number of CA certificates, 1 to 4
      each CA certificate      \  version (1): 1 or 2 | length (2) | certificate
      certificate of the phone /
1     number of network keys, 1 to 4
32    each network key, without prefix
      configuration, UTF-8 without NUL, up to the signature
64    signature
```

A certificate is the binary form that Nebula puts into PEM (`Certificate.Marshal`).

**Signature.** Ed25519ctx (RFC 8032 section 5.1) with the key of the CA, over everything
before the signature, with the context `bok enroll reply 1`:

```go
caKey.Sign(nil, content, &ed25519.Options{Context: "bok enroll reply 1"})
```

It binds the request with both keys, name and version, the time, all CAs including the one of
the signer, the certificate, the network keys and the configuration.

Nebula signs certificates with plain Ed25519. The context form puts the text
`SigEd25519 no Ed25519 collisions` in front of all hashed data. In a plain signature its place
is taken by the point R, and this text is not a valid point. So neither signature can be valid
as the other, whatever was signed. This holds for certificates of versions 1 and 2, because
both use the same function.

**Order of the checks in Open:**

| Step | Check | Code |
|---|---|---|
| 1 | the state can be read (section 13.8) | `internal` |
| 2 | text form, at least 56 bytes | `format`, `version` |
| 3 | the first 8 bytes belong to the request of the state | `other_device` |
| 4 | `knownCA` is given if the request was made with an existing node key | `other_ca` |
| 5 | decryption | `format` |
| 6 | the plaintext has the form above. Each certificate has the curve Curve25519, and `Marshal` returns the same bytes. No network key twice | `format` |
| 7 | the request hash is that of the state | `other_device` |
| 8 | each CA is accepted by `CAPool.AddCA`, where `ErrExpired` counts as accepted, and none appears twice. The issuer of the certificate is one of them: the *signer* | `format` |
| 9 | with `knownCA`: the fingerprint of the signer is in it | `other_ca`, or `ca` if `knownCA` cannot be read |
| 10 | the signature is valid with the key of the signer | `other_ca` |
| 11 | the certificate is not a CA, `VerifyCertificate` accepts it at its own `NotBefore`, and it belongs to the private node key | `format` |

- Bytes behind the fields of a certificate are refused in step 6. An unknown field inside the
  details of a version 2 certificate is accepted, as in Nebula: signature and fingerprint cover it.
- `AddCA` checks the length of the public key. `ed25519.VerifyWithOptions` must not be called
  before it, because it panics with a key of another length.
- The CA in the reply is only used if its fingerprint is known. Another certificate with the
  same name or even the same key is a different CA.
- Validity is not compared with the clock here. `bok_check` does it and has codes for it.
- The configuration is not checked here either, except for UTF-8 and NUL.
- Errors of Nebula's package `cert` are replaced by texts of our own, such as
  `content: CA certificate not usable`, because they quote names from the certificates.
- Everybody who has the request can create an encrypted text that reaches step 6. The parser
  must therefore be as robust as one for network input.

### 13.6 Names

A name is valid if

- it is valid UTF-8 with 1 to 64 characters (code points) and at most 253 bytes, the limit of
  Nebula
- `unicode.IsPrint` is true for each character. This excludes control characters, all
  characters that change the direction of text, zero-width characters, private and unassigned
  ones, line separators and all spaces except U+0020
- no character has the property `Other_Default_Ignorable_Code_Point` or `Variation_Selector`,
  and none is U+2800. These are invisible although they count as printable
- it neither begins nor ends with a space and does not begin with a combining mark

Letters of all scripts are allowed. Two names can therefore look the same and be different,
for example with a Cyrillic letter. The program makes this visible: it prints names and groups
with `strconv.Quote`, a name on a line of its own, and if it contains characters outside
ASCII, a second line with their numbers (`strconv.QuoteToASCII`). This also shows what a text
written from right to left contains.

Nebula's firewall rules can name hosts. **A phone that gets the name of another node gets its
rights in such rules.** The administrator must therefore look at the name, or set it with
`-name`. No file name is ever formed from it, because it may contain `/`.

Because the tables of Unicode grow, a newer Go version can accept more names than an older
one. The result is an error, never a different name.

`DisplayName` is for names that did not go through this check, such as that of a CA. It
replaces each character that is not allowed by U+FFFD and cuts after 64 characters.

### 13.7 bok enroll

```
bok enroll -template FILE -out FILE (-networks LIST | -cert FILE) [flags] REQUEST
```

| Flag | Meaning | Default |
|---|---|---|
| `REQUEST` | file with the request, or `-` for a pipe | required |
| `-ca-crt FILE` | CA certificates for the phone, 1 to 4. The first one signs | `ca.crt` |
| `-ca-key FILE` | private key of the first CA certificate | `ca.key` |
| `-keys FILE` | network keys in the form of a key file | `keys` |
| `-template FILE` | configuration for the phone | required |
| `-networks LIST` | VPN addresses with prefix length, separated by commas | required without `-cert` |
| `-groups LIST` | groups, separated by commas | none |
| `-name NAME` | name in the certificate | name in the request |
| `-duration TIME` | validity from now on, for example `2160h` | `8760h`, at most until the CA ends |
| `-cert FILE` | existing certificate of this phone. No new one is signed | |
| `-check CODE` | the code, instead of the question. Requires `-name` or `-cert` | |
| `-out FILE` | file for the reply. The new certificate goes to `FILE.crt` | required |
| `-qr` | also show the reply as a QR code | |

**The request is foreign text.** It never passes through a shell or the terminal:

- The text itself is not accepted as an argument, because pasting it into the command line of a
  shell can execute it.
- With `-`, standard input must not be a terminal. Otherwise a pasted message could contain more
  than the request: the code of the attacker as the answer to the question, or commands that the
  shell executes after the program has ended.
- File or pipe are read to the end. Only white space may precede or follow the request. All
  other text is an error, because it damages the prefix or the length.
- From the end of reading the files on, the program switches off the line mode of the terminal and
  reads each character itself. In line mode, characters such as Backspace or Ctrl-U in a pasted text
  could delete what came before them, and with it the mark of the paste. Backspace, Ctrl-U, Enter
  and Ctrl-D work as usual. Other control characters are ignored in the code. Characters outside
  ASCII are shown as `?`.
  Ctrl-S has no effect, because blocked output could keep a signal from ending the program. The
  settings to restore are read at this time and not earlier: a program at the other end of the pipe
  may have switched off the echo for a password.
- Input is discarded before each question and before the program ends, until nothing has arrived for
  0.5 seconds, because a pasted text comes in several parts. After 5 seconds, the program says that
  input is still arriving, and goes on discarding until there is silence.
- The program switches on bracketed paste (`ESC[?2004h`) before each question and switches it off at
  the end, also after a signal, but not if `TERM` is `dumb`. The terminal then puts pasted text
  between `ESC[200~` and `ESC[201~`. An answer with one of these marks counts as wrong, whatever
  follows, also for the passphrase. After a mark, the program waits for 2 seconds of silence instead
  of 0.5, even after the second one, because pasted text can contain a false one.
- An answer also counts as pasted if more input follows within 0.1 seconds. A message could begin
  with the code of the attacker. If the terminal has no marks and the paste pauses for longer
  directly behind the code, it is not recognised. The rest of a paste reaches the shell only after a
  pause of more than 0.5 seconds, or 2 seconds with marks.
- `SIGINT`, `SIGQUIT`, `SIGTERM` and `SIGHUP` end the program with exit code 1, after the same wait
  for silence, and nothing is signed or written. This is checked before step 8 and, together with
  the change to writing, directly before the first file is created. From then on, signals have no
  effect: both files are completed, and the program ends as usual. `SIGHUP` stays ignored if it was
  so at the start (`nohup`). `SIGTSTP`, `SIGPIPE` and `SIGXFSZ` are ignored. The first comes from a
  character that can be part of a pasted text, the others could end the program between the files.

The command works on Linux only, because the check of the template is part of the library. On
other systems it ends with `enroll works on Linux only`.

`-cert` excludes `-networks`, `-groups`, `-name` and `-duration`.

**Steps.** Each error ends the program. Nothing is signed before step 8, and nothing written
before step 9.

1. Read the command line and all files. `ca.key` and the key file follow rules 1 to 3 of
   section 4.3, so a file that all users can read is refused. The others must be regular files
   of at most 64 KiB, the template of at most 32 KiB. An encrypted CA key is recognised here,
   but not opened.
2. `FILE` and `FILE.crt` must not exist. With `-cert`, this concerns only `FILE`.
3. Check the CA: Curve25519, not expired.
4. Determine the content of the certificate:
   - version: that of the first CA certificate. Version 1 allows exactly one IPv4 address
   - not before: now minus 5 minutes, but not before the CA. Otherwise a phone whose clock is
     slightly behind would refuse a reply that it reads at once
   - not after: now plus `-duration`. The default is one constant, `defaultDuration`. With it,
     the end of the CA is the limit. An explicit value beyond it is an error
   - public key: that of the request. No unsafe networks, not a CA
   - with `-cert`: the file contains one certificate, not expired, issued by the first CA,
     with the public node key of the request
5. Check the template (below). With `-cert`, the certificate must not be on its `pki.blocklist`.
6. Print the summary. Ask for the code, at most three times. An empty answer ends the program.
7. If necessary, ask for the passphrase of the CA key, at most three times. The key must
   belong to the first CA certificate.
8. Sign the certificate with `TBSCertificate.Sign`, then create the reply with `Seal`. The
   time of creation is the clock of this computer.
9. Write `FILE.crt`, then `FILE`, both with `O_EXCL` and mode 0600, and flush them to the
   disk. If the second one fails, the first one stays, because the certificate exists. With
   `-cert`, only `FILE` is written.
10. Print the result, the QR code if requested, and behind it the code of the network.

**Dialogue**

```
$ bok enroll -networks 10.20.30.7/24 -groups phones -template phone.yml -out phone.reply request.txt
Name:      "phone"
Networks:  10.20.30.7/24
Groups:    "phones"
Valid:     2026-12-29 20:55 UTC to 2027-12-29 21:00 UTC
Keys:      5f0e6d7c8b9a
CA:        "example-net", signs
Code of the network: 7W2T-K3N7-R1QP-EB95

Ask the user for the code on the phone, by telephone or in person, not the way
the request came. If the phone does not know this network yet, read the code of
the network to the user in the same call.
Code on the phone: wfqg wm6w tzkc fpqq
Passphrase of the CA key:
Certificate: phone.reply.crt, fingerprint 1cd91f924a7e...
Reply:       phone.reply, 1134 characters
Keep the certificate. Its fingerprint is needed to block the phone if it is lost.
Code of the network: 7W2T-K3N7-R1QP-EB95
If the phone does not know this network yet, the app asks for this code. Read
it to the user by telephone or in person, never send it in a message.
```

- With `-cert`, the first line is `Existing certificate, no new one is signed`. The other
  values come from that certificate. If it has unsafe networks, there is a line `Unsafe:`.
- **What is signed is shown completely, or nothing is signed.** The filter for output (section 4.4)
  is applied to each line on its own. A name or group that it would change is refused before the
  question, because the administrator would sign something that he cannot see.
- There is one line `CA:` for each CA certificate, because the phone will trust all of them:
  `"example-net", signs` for the first one, `"old-net", code 8M6D-..., also trusted` for the others.
  If the filter would change the name of a CA, `name cannot be shown` without quotes replaces it.
- **Code of the network** is what app and program call the code of the first CA, because the user
  of a phone does not know what a CA is. It has a line of its own behind the CAs. It is repeated at
  the end, also with `-cert`, because the app asks for it when the reply has arrived. The program
  cannot know whether the phone already knows the network, so the text leaves this open.
- `bok network-code FILE` prints the lines `CA:` and the code of the network for a file as for
  `-ca-crt`. It needs no request and no key. The file is checked as by `bok enroll`, with the same
  errors, so both show the same code or none. In a window it breaks long lines in the same way.
  Without exactly one file it ends with
  `network-code needs the file with the CA certificate as its only argument`, and on other systems
  with `network-code works on Linux only`.
- If a group contains characters outside ASCII, each group has a line of its own. Letters written
  from right to left would otherwise change the order of the groups.
- The program breaks long lines itself and indents the rest by 11 characters. If the terminal did
  it, a name with the right length could look like another line of the summary. If the window is
  too low for the summary and the question, a text in front of the question says so:
  `The window has 24 lines, but this needs 31. Scroll up and read all of it.`
- Warnings of the check of the template appear before the question as `Warning: TEXT`.
- The fingerprint is printed completely. With `-cert`, the lines about the certificate are
  missing.
- The expected code is never printed, not even after a wrong answer. Otherwise it would be
  tempting to copy it.
- Questions and answers use the terminal of the process, `/dev/tty`. So they work while the
  request comes from a pipe. Without a terminal, the program needs `-check` and a CA key
  without a passphrase.
- The passphrase is not shown while it is typed. There is no flag and no environment
  variable for it.
- The summary goes to the terminal, or to stderr if there is none, so that it is always visible
  next to the question. The result and the QR code go to stdout. Everything except the QR
  code passes the filter for output (section 4.4). Neither the reply nor any secret is printed
  as text.

**Exit codes.** 0 if the reply was written, also if the QR code could not be shown. 1 in all
other cases, with `bok: TEXT` on stderr as for the other commands.

| Text | Case |
|---|---|
| `-template is missing` | also `-out is missing`, `-networks or -cert is missing`. This and the next three rows are followed by `Run "bok enroll -h" for the usage.` |
| `-cert and -networks exclude each other` | also with `-groups`, `-name`, `-duration` |
| `-check needs -name or -cert` | |
| `enroll needs the file with the request as its last argument, or - for a pipe` | no `REQUEST`, or more than one |
| `request: TEXT` | an error of `ParseRequest`, texts in section 13.9, also for a file above 64 KiB |
| `request: must come from a file or a pipe, not from the terminal` | |
| `NAME: ...` | a file cannot be read, texts as in section 4.4 |
| `CA certificate: uses the curve P256, enrolment needs Curve25519` | |
| `CA certificate: expired` | |
| `CA key: does not belong to the first CA certificate` | |
| `CA key: wrong passphrase or damaged file` | after three attempts |
| `networks: entry N is not an address with a prefix length` | |
| `networks: a CA of version 1 allows exactly one IPv4 address` | |
| `name: not allowed, use -name` | see section 13.6, or the filter for output would change it. Also for a value of `-name` |
| `duration: longer than the validity of the CA` | also `duration: must be positive` |
| `certificate: does not belong to the node key of this request` | with `-cert`. Also `was not issued by the first CA certificate` and `expired` |
| `certificate: is on the block list of the template` | with `-cert` |
| `template: contains a secret` | |
| `template: pki.ca must not be set, the reply contains it` | also `pki.cert`, `pki.key` |
| `certificate: TEXT` | Nebula refuses the properties, for example a group that the CA does not allow |
| `template: TEXT` | an error of `bok_check` |
| `FILE: already exists` | |
| `the code does not belong to this request, nothing was signed` | after three attempts, or with `-check` |
| `no terminal for the question, use -check` | |
| `terminal: no questions while the program runs in the background` | the shell could show the passphrase after `fg` |
| `CA key: needs a passphrase, but there is no terminal` | |
| `no code, nothing was signed` | after an empty answer |
| `CA certificate: not valid yet`, `certificate: not valid yet` | |
| `CA certificate: number N is not the certificate of a CA` | also `appears twice` |
| `NAME: not the private key of a CA` | also `not a certificate of Nebula`, `certificate N is not usable`, `more than one certificate`, `more than four certificates` |
| `groups: entry N is empty` | also `is not allowed`, if the filter for output would change it |
| `certificate: contains a name that cannot be shown` | with `-cert`, the same for its name and groups |
| `template: not a text in UTF-8` | also with NUL |
| `the codes cannot be calculated` | the Go runtime refuses the algorithm |
| `the reply is too large` | more than 60000 characters |

**Template.** It is the configuration for all phones, without anything that belongs to one of
them:

- It must not contain a secret: `HideKeys` must return it unchanged. This finds network keys,
  private keys in PEM form and states of requests, also in comments. `HideSecrets` must return its
  settings unchanged, which finds keys written with escape sequences.
- `pki.ca`, `pki.cert` and `pki.key` must not be set. Other options of the section are
  allowed, above all `pki.blocklist`.
- It must pass `Library.Check`, the function behind `bok_check`, with the network keys. This
  check needs a private key, which only the phone has. The program therefore creates a
  temporary CA, node key and certificate in memory, checks with them and discards them. They
  have the versions, names, networks, groups and validity of the real ones, so that a
  certificate that the CA may not issue is found here as well. The real CA key is not needed.
- The limits of section 12.7 apply, so that the phone accepts what is accepted here.
- If `static_host_map` contains names, a warning appears, as in the library. Use addresses.
- It is sent unchanged, including comments. Comments make the reply larger.

**QR code.** It contains the text of the file, drawn with half blocks in black on white, set
with escape sequences, so that it does not depend on the colours of the terminal. This output
does not pass the filter, but it consists only of block characters and these sequences. The
program takes the error correction level M, or L if M does not fit into the window, and prints
nothing if L does not fit. The window needs three more lines than the QR code, for the code of
the network behind it. If stdout is not a terminal, there is no limit:

```
The reply does not fit into a QR code in this window (needs 121 x 64), use the file.
```

or `The reply is too large for a QR code, use the file.` above 2953 characters. Level M holds
2331. A window of this size usually needs a smaller font. The table shows the size of the QR
code alone, without the three lines behind it:

| Configuration | Reply | Level M | Level L |
|---|---|---|---|
| 331 bytes | 1150 characters | 137 x 69 | 121 x 61 |
| 897 bytes | 1904 characters | 169 x 85 | 153 x 77 |

The code comes from `github.com/skip2/go-qrcode`, which `bok-cert` already uses. Only
`cmd/bok` imports it, so it is not part of the library.

### 13.8 State

```
offset  size  content
0       1     1 if the request was made with an existing node key, otherwise 0
1       32    private node key
33      32    private encryption key
65      1     n, length of the name
66      n     name
```

The text form is `bokstate1:`. `Open` calculates request and hash again from it, so the state
cannot contradict itself. It is neither encrypted nor authenticated: whoever can read or
change the storage of the app has everything in any case.

A state opens every reply for its request, as often as needed, also in another process.
Nothing is recorded in it.

### 13.9 Functions of the library

```c
char *bok_enroll_request(const char *name, const char *node_key);
char *bok_enroll_open(const char *state, const char *reply, const char *known_ca);
```

They do not depend on the state of the node, use no network, no files and no log, and may run
at the same time as every other function. Each takes some 10 ms or more, so they do not belong
on the thread of the user interface.

**bok_enroll_request**

```json
{"request": "bokreq1:...", "check": "WFQG-WM6W-TZKC-FPQQ", "state": "bokstate1:..."}
```

**bok_enroll_open**

```json
{
  "network": "example-net",
  "ca_check": "7W2T-K3N7-R1QP-EB95",
  "known": false,
  "created": "2026-12-30T00:00:00Z",
  "config": "...",
  "keys": "bok1:...\n",
  "pki": {"ca": "-----BEGIN NEBULA CERTIFICATE V2-----\n...", "cert": "...", "key": "..."}
}
```

- `network` is the name of the signer, through `DisplayName`. It can be empty for a CA of
  version 1. The sender chooses it, so at the first enrolment it proves nothing.
- `ca_check` is the code of the signer.
- `known` is true if `known_ca` was given and contains the signer. Only then may the app store
  the result without a comparison of the code.
- `created` is the time of creation in UTC, as stated by the computer of the administrator.
- `pki.ca` contains all CAs in the order of the reply. It replaces the stored ones completely.
- `config`, `keys` and `pki` go unchanged into `bok_check` and `bok_start`.

Errors are `{"code": "...", "error": "..."}`:

| `code` | Function | Text | Meaning |
|---|---|---|---|
| `name` | request | `name: not allowed` | section 13.6 |
| `key` | request | `node key: not a private key for Curve25519` | |
| `format` | open | `not a reply of Bok`, `damaged`, `longer than 64 KiB`, `content: ...` | copied incompletely, another text, or not made by Bok |
| `version` | open | `made for another version of Bok` | one side needs an update |
| `other_device` | open | `made for another request` | also for an older request of the same phone |
| `other_ca` | open | `not signed by a CA of this network`, `known_ca is needed for a request with an existing node key` | |
| `ca` | open | `known_ca: not usable` | |
| `internal` | both | `state: damaged`, `internal error: ...` | |

`ParseRequest` uses the texts of `format` and `version` with `request` instead of `reply`.

A NULL or empty `known_ca` means the first enrolment. **An app that passes NULL by mistake
loses the protection.** As a safeguard, this is refused for a request with an existing node
key. For a renewal with a new node key, which is better, the app itself has to remember for
which network the request was made.

**Procedure in the app**

| State of a request | Event | Result |
|---|---|---|
| none | `bok_enroll_request` | open. The app stores `state`, the network or "new", `request` and `check` |
| open | error of `bok_enroll_open` | open |
| open | reply with `known` true | checking |
| open | reply with `known` false | comparing. The result exists in memory only |
| comparing | code confirmed | checking |
| comparing | code wrong, or app closed | open |
| checking | `created` is earlier than that of the stored settings | ask the user, then checking or open |
| checking | `bok_check` reports any error | open. Nothing is stored. A corrected reply can follow |
| checking | `bok_check` accepts | stored. Then delete the `state` |
| open | user discards the request | none |

What the app has to do:

- Offer to share the request without its code, and never put both into one message. Next to
  the code, say that it is to be read out by telephone or in person.
- Store `state` encrypted, and delete it as soon as the result is stored.
- At the first enrolment, let the user type the code of the CA, and call it "code of the network"
  as `bok enroll` does. A button alone will be pressed without a comparison. `SameCheck` in section
  13.4 describes the tolerant comparison.
- Store a result without this comparison only if `known` is true.
- Never store a result that `bok_check` refuses, also not with `cert_expired` or
  `cert_not_yet_valid`. Working settings would be lost otherwise.
- Do not start or store a new network before the comparison. If a network with the same name
  exists, say that it is a different one.
- Always pass the stored `pki.ca` as `known_ca` for a known network. If this fails with
  `other_ca`, do not offer to try again without it, and do not propose to delete the network.
  This is what an attacker wants to achieve. Deleting a network and enrolling again must be
  possible, but only as an action that the user starts on the advice of the administrator (A
  7.2).
- **Time.** Show `created` before storing, and store it with the network. If the network
  already has settings with a later time, show both times and ask before replacing them. This
  also covers several open requests for the same network, whose replies can arrive in any
  order. If several replies for one request exist, take the latest one. The time is only a
  statement of the administrator's clock: do not refuse a reply because of it, and do not
  compare it with the clock of the phone.

### 13.10 Test vectors

Calculated with an independent program in Python. Its HPKE, Ed25519 and Nebula certificates
are written from the specifications. From libraries it takes only X25519, ChaCha20-Poly1305,
SHA-2, HMAC and PBKDF2. All keys are counting patterns. White space in the texts has no
meaning.

```
private node key
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
private encryption key
  202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
Ed25519 seed of the CA
  404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
ephemeral private key of HPKE
  606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
network key
  808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
name
  phone
configuration, with a line break at the end
  bok: {}
time of creation
  1798588800
request
  bokreq1:j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF81gHLWNliA0a7qMprfkSE4OFHtIaKOO3XpZdDS
  zRZiVAVwaG9uZQ
request hash
  3b0e567f6f29bedc806ccb6be9a26c96ee35ffa6822987baa42392d35f10106c
code of the request
  WFQG-WM6W-TZKC-FPQQ
state
  bokstate1:AAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3OD
  k6Ozw9Pj8FcGhvbmU
CA certificate: version 2, example-net, 1767225600 to 2082758400
  308182a01c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff109551147
  6adc8369db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc4
  1ac21cce9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe8
  04
its fingerprint
  8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d
code of the CA
  7W2T-K3N7-R1QP-EB95
certificate: version 2, phone, 10.20.30.7/24, group phones, 1767225600 to 2082758399
  3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
  208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
  e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
  50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
  01
signed content
  3b0e567f6f29bedc806ccb6be9a26c96ee35ffa6822987baa42392d35f10106c6b34498001020085308182a0
  1c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff1095511476adc8369
  db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc41ac21cce
  9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe8040200b1
  3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
  208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
  e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
  50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
  0101808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f626f6b3a207b7d0a
signature
  1fa19091965f52eeefa8718b2723f1e6a9729fa71513070c5e35aa1b37c75ccac735a67d3559126ab95ac014
  503edf0a84a4722e6835a0439aeded12dfe8b202
reply
  bokrep1:Ow5Wf28pvtxnXdV07XeJMQs9LnaB83kLRmx3OxUh_s82V3lYNx6lLzWJkZPzh5TvBOuUk8BAUZTPeSUz
  dqVf7pjG9suVC-fwWCNx_r52S_unDtzbmbVoHfaTklXcnZW6IIjqQFtT4HOyuV-HkAXiwKQoSVfqp3JYpknv9H3N
  dvGVH8A0u2pIuGW6MC086oeh8wO635O32iQSUzfXz2Y44F7MCAuF7cg_O-rRdjIYpmclpCoP0dyqLMJ73H3UAgE1
  C1JyOrINpccj_KZA6cbEkBhJVdw9hnx0CKd72iG3G9wpHAp4Jckw-RPekF1PuUIepiB3ku5QzSrkVr9wNdqcp3Eo
  rCtJCzM4cpFbnMXp6eK66T7hHFBpJ9P1Z-pCZ_7h9JXD7eHT09PAmIhP_a1DJ9vZ8dGazLkrc3gz78ArdxLE9HwG
  _6YY81ogJP6ZzPuqKZtzJVDBCwoZvmqBt1ZzzETwMMAjCOJBAmAk4fJHc0wRskJ6j-3GbB_f2Qd2m7YGy3GYr5sJ
  b45BGVy2fjvmZg7zFhuTFwTeT3MXl8-mgBdVv-9xE3bzu90ZCENSBf5uMFzbFKs5PbNZNfSU2l9zjTYeAxyJ9luD
  6QdrrZalbaWS2898VvxLIDJ_jKyySFSXULVBlKQOwuqwByU7xpxMq6UxPMPzaUTQt-5AOlmTS2eZoQ
```

`Open` with this state, this reply and the CA must return these values. Go's `crypto/hpke`
does not accept a chosen ephemeral key, so the reply cannot be reproduced with `Seal`. For
that direction the test opens its own result, and the independent suite opens replies of the
program with the Python implementation.

## 14. Invitations

ARCHITECTURE 7.3 explains the purpose and the risks. This section uses the terms, functions and
rules of section 13 and describes only the differences.

### 14.1 Package

In `internal/enroll`:

```go
// Invitation is what a phone needs to join. It contains private keys and is never printed.
type Invitation struct {
	Reply
	NodeKey [32]byte // private, X25519
}

// Text checks the invitation like OpenInvitation and signs it with the key of the issuer of
// Cert. The result is not encrypted and only for the screen.
func (i *Invitation) Text(caKey ed25519.PrivateKey) (string, error)

// SealFile does the same, and encrypts the result with a new password.
func (i *Invitation) SealFile(caKey ed25519.PrivateKey) (text, password string, err error)

// OpenInvitation opens an invitation. scanned is true if it comes directly from the camera.
func OpenInvitation(text string, scanned bool, password, knownCA string) (*Opened, error)

// Parts splits the result of Text for the QR codes, section 14.4.
func Parts(text string) ([]string, error)
```

`Opened` is the type of section 13.1. The parser, the checks of the certificates and the limits
are the functions of section 13.5, not copies of them. `Invitation` has the methods `Format`
and `MarshalText` of `Reply`.

### 14.2 Format

Text form as in section 13.2 with the word `bokinv`, so `bokinv1:`. At most 60000 characters
are created and 65536 bytes read. The version is that of all formats together.

```
size  content
1     form: 0 not encrypted, 1 encrypted
...   form 0: plaintext
      form 1: salt (16) | ciphertext with tag (16)
```

**Plaintext.** That of a reply (section 13.5), except that its first 32 bytes are the private
node key instead of the request hash. The signature is Ed25519ctx with the context
`bok invite 1` over everything before it. So the signature of a reply or certificate is never
valid for an invitation, and the reverse.

**Encryption.**

```
password   = 10 random bytes, written as in section 13.4
key        = PBKDF2-HMAC-SHA256(password without hyphens, "bok invite file 1" | salt,
                                65536 iterations), 32 bytes
ciphertext = ChaCha20-Poly1305(key, nonce: 12 zero bytes, plaintext,
                               additional data: the byte of the form)
```

Each file has a new password and a new random salt, so no key is used twice and the nonce may
be constant. A typed password is normalised like a typed code: white space and hyphens are
removed, upper case, O is 0, I and L are 1.

**Order of the checks in OpenInvitation:**

| Step | Check | Code |
|---|---|---|
| 1 | text form. The form is 0 or 1, and with form 1 there are at least 33 bytes | `format`, `version` |
| 2 | form 0 is only accepted if `scanned` is true | `not_encrypted` |
| 3 | form 1: there is a password | `password_needed` |
| 4 | form 1: the password has 16 characters of the alphabet, and the decryption succeeds | `password_wrong` |
| 5 | the plaintext, as in step 6 of section 13.5 | `format` |
| 6 | the CAs and the signer, as in step 8 there | `format` |
| 7 | with `knownCA`, as in step 9 there | `other_ca`, `ca` |
| 8 | the signature is valid with the key of the signer | `other_ca` |
| 9 | the certificate, as in step 11 there, with the node key of the invitation | `format` |

- With form 0, a password that was given is ignored.
- **Step 2 is what makes a file trustworthy.** Without it, an attacker could replace an
  encrypted file by an open one with his own network, and the user would never be asked for
  the password.

| Code | Text |
|---|---|
| `format` | `not an invitation of Bok` for a text of another kind, `damaged` for an unknown form or a wrong length, otherwise as in section 13.9 |
| `not_encrypted` | `the invitation is not encrypted, it must be scanned from the screen` |
| `password_needed` | `the invitation needs a password` |
| `password_wrong` | `wrong password, or the invitation is damaged` |

`Text` and `SealFile` run steps 5, 6 and 9 on the finished content, like `Seal` of a reply.
Their own errors are those of `Seal` in section 13.1, with `the invitation is too large`.

### 14.3 bok invite

```
bok invite [FLAGS] NAME                 invite a phone
bok invite -settings [-config PATH]     print the settings for phones, taken from a node
bok invite -list                        list the certificates in phones
```

| Flag | Meaning | Default |
|---|---|---|
| `NAME` | name of the phone in the certificate, rules of section 13.6 | required |
| `-file FILE` | write an encrypted file and show its password, instead of the QR codes | |
| `-networks LIST` | VPN addresses of the phone | see Addresses |
| `-groups LIST` | groups. An empty value means none | none, or those of the earlier certificate |
| `-duration TIME` | validity as for `bok enroll` | 8760h, at most until the CA ends |
| `-template FILE` | configuration for the phone, rules of section 13.7 | `phone.yml` |
| `-ca-crt`, `-ca-key`, `-keys` | as for `bok enroll` | `ca.crt`, `ca.key`, `keys` |

Flags may also stand behind the name. `-settings` accepts only `-config`, and `-list` nothing.
The command works on Linux only: `invite works on Linux only`.

**Normal case.** In the directory with `ca.crt`, `ca.key` and `keys`, once:

```
sudo bok invite -settings > phone.yml
```

and from then on `bok invite tablet`, without root. `sudo` is needed because only root and the
service can read `/etc/bok`. The shell creates `phone.yml` for the user.

**Order**

1. Parse the command line. The name must be valid and displayable.
2. Read CA, CA key, network keys and template, with the rules and errors of section 13.7. If
   the default `phone.yml` is missing or empty: `phone.yml: missing or empty, create it once
   with: sudo bok invite -settings > phone.yml`, in one line. The shell leaves an empty file if
   that command fails.
3. Create the directory `phones` in the current directory with mode 0700 if it is missing, and
   lock it with `flock`. If it is locked: `another bok invite is running`.
4. Determine the content of the certificate.
5. Check the template as in section 13.7. Create the complete invitation once with a temporary
   CA and node key. This finds everything that the phone would refuse, and gives the size.
6. For QR codes: the text must fit into 64 parts, and the window must have at least 45 columns
   and 24 lines. For a file: it must not exist, and its directory must exist
   and be writable.
7. Show the summary.
8. Ask `Type yes to sign: `. Every other answer, also an empty or pasted one, ends the program
   with `stopped, nothing was signed`.
9. Ask for the passphrase of the CA key if necessary.
10. Create the node key, sign the certificate and create the invitation.
11. Write the certificate to `phones/FINGERPRINT.crt`, mode 0600, `O_EXCL`, flushed to the
    disk. With `-file`, then the file in the same way. Release the lock.
12. Print the result. With `-file` this ends the program.
13. Show the QR codes (section 14.4).

An invitation always needs a terminal, otherwise the error is `invite needs a terminal`. No flag
replaces the question. The private node key and the invitation are never written to a file, to
stdout or to stderr, except encrypted by `-file`. The password only goes to the terminal.

Signals end the program as in section 13.7. They have no effect during steps 11 and 12. During
step 13 they first erase the codes. The exit code is 0 if the certificate was written and the display
ended by a key or by time or the file was written, otherwise 1.

**Summary.** That of section 13.7 without the line `Code of the network`, with these changes:

```
Invitation for a new phone
Name:      "tablet"
Networks:  10.20.30.3/24
Groups:    none
Valid:     2026-12-30 20:55 UTC to 2027-12-30 21:00 UTC
Keys:      5f0e6d7c8b9a
CA:        "example-net", signs
Reached:   10.20.30.1 at 203.0.113.10:23817
```

- For a renewal the first line is `Invitation for a phone that already has a certificate`. If a
  certificate of this name in `phones` has not expired, a line `Earlier:` shows its fingerprint
  and the end of its validity: `1cd91f924a7e..., valid until 2027-12-30 21:00 UTC`. If there are
  several, `Earlier:` shows `3 certificates are still valid, see bok invite -list. The latest:`,
  and a line without a label below it the one with the latest `NotBefore`.
- If a renewed certificate has unsafe networks, there is a warning: `the earlier certificate has
  unsafe networks, the new one has none`.
- `Reached:` has one line for each lighthouse with its addresses in `static_host_map`.
- If all of these are private, link-local or loopback addresses, there is a warning: `the
  lighthouses only have private addresses, the phone cannot connect from the Internet`.

**Addresses.** Certificates are read from `phones` and from the files `*.crt` in the current
directory. Certificates of CAs do not count. In the current directory, a file without a PEM block
of a Nebula certificate is ignored. In `phones` it is an error. Everything else that could hide an
address in use is an error in both places: a file that must not be read, one of more than 1 MiB,
and one with a certificate that is not usable.

- *Renewal:* there are certificates of this name in `phones` that a CA of `-ca-crt` has issued.
  Networks and groups are those of the one with the latest `NotBefore`. If several have the
  same and differ in networks or groups: `name: "tablet" has several certificates, use
  -networks and -groups`. One of the two flags is not enough then. Otherwise a flag replaces only
  its own part.
- *All certificates of this name in `phones` are from other CAs:* `name: "tablet" has a
  certificate of another CA, use -networks and -groups`. The phone would otherwise lose its
  address and groups without a word.
- *A certificate of this name exists only in the current directory:* `name: "tablet" already
  has a certificate in FILE, move it to phones to renew it`. The phone would otherwise get the
  rights of a node of this name, or lose its address and groups.
- *New phone:* its networks are those of the certificates in `phones` that a CA of `-ca-crt`
  has issued, or if there are none, of those in the current directory. They must all have the
  same set of networks. Otherwise, or without a certificate: `networks: cannot be determined,
  use -networks`.
- In each of these networks the new address is the one after the highest that is in use. If
  this leaves the network, it is the lowest free one. The address of the network and the last
  address of an IPv4 network are not used, except in networks of 1 or 2 addresses. Without a
  free one: `networks: no free address, use -networks`.
- *In use* are the addresses of all certificates in both places, whoever issued them and also if
  they have expired, and the VPN addresses in `static_host_map`, `lighthouse.hosts` and
  `relay.relays` of the template. An address is never given out again by itself, except when the
  end of the network was reached.
- An address in use, also one from `-networks` or an earlier certificate, is an error, unless it
  belongs only to certificates of the same name: `networks: 10.20.30.1 is already in use`.
- "Issued by a CA" means that `VerifyCertificate` accepts the certificate at its own `NotBefore`.

**Settings.** `bok invite -settings` reads the configuration of a node as `bok` itself does, by
default from `/etc/bok/config.yml`, and prints YAML to stdout with these and only these options:

| Option | Value |
|---|---|
| `bok` | that of the node without `key_file` and `public_addrs`, otherwise an empty mapping |
| `lighthouse.hosts` | that of the node. If it is a lighthouse itself, also its own VPN addresses |
| `static_host_map` | the entries for lighthouses and relays. If the node is a lighthouse or relay with `bok.public_addrs`, also one for each of its own VPN addresses with these, and with `listen.port` for those without a port |
| `static_map.network` | if set, and one of these entries contains a host name |
| `relay.relays` | that of the node. If it has `relay.am_relay`, also its own VPN addresses |
| `listen.host` | `"::"` if one of these entries contains an IPv6 address, or a host name and `static_map.network` is set to something other than `ip4`, which is Nebula's default. Otherwise the phone could not reach it |
| `tun.mtu`, `cipher`, `pki.blocklist` | if set |
| `punchy` | `punch: true`, `respond: true` |
| `firewall` | everything outbound, only ICMP inbound |

- The own VPN addresses come from the certificate in `pki.cert`, a file or a PEM text. It is
  read only if the node is a lighthouse or relay. So a copy of the configuration of another
  node also works on a computer that is not a node.
- The `bok` section must be valid, with the errors of section 4.4. `key_file` is not checked.
- From the configuration of a lighthouse, the result names only this one, also if
  `static_host_map` contains others: nothing there says that they are lighthouses.
- Empty lists and mappings are left out, except `bok`.
- Without a lighthouse that has an address: `settings: no lighthouse with an address in PATH`.
  For a lighthouse without `bok.public_addrs`: `settings: the node is a lighthouse without
  bok.public_addrs`.
- Routes, DNS and everything else can be added to the file by hand. It also serves as the
  template of `bok enroll`. **It does not follow later changes** of the network, such as a new
  lighthouse or a longer block list.

**Result** on stdout:

```
Certificate: phones/1cd91f924a7e....crt
If somebody else could have seen the codes, block this certificate and change the network key.
```

With `-file` the second line is `Invitation:  tablet.invite, 1240 characters`. The terminal
then shows:

```
Password:    7W2T-K3N7-R1QP-EB95
Read the password to the user by telephone or in person, never send it in a message.
```

**bok invite -list** prints one line for each certificate in `phones` to stdout, sorted by
name, then by the end of its validity: name in quotes, networks, `until` and the end of the
validity, fingerprint. The fields are separated by two spaces. Names that are not displayable
or contain characters outside ASCII are shown with `strconv.QuoteToASCII`. Without the
directory: `phones: no such file or directory`.

**Other errors**, in addition to section 13.7:

| Text | Case |
|---|---|
| `invite needs one name for the phone` | no `NAME`, or more than one. This, the next four rows and `name: not allowed` are followed by `Run "bok invite -h" for the usage.` |
| `-settings accepts only -config` | |
| `-list accepts nothing else` | |
| `-config needs -settings` | |
| `-file needs a name` | empty value |
| `name: not allowed` | |
| `FILE: too large` | a file with certificates above 1 MiB |
| `settings: pki.cert is missing` | the node is a lighthouse or relay |
| `terminal: the display ended, because the program is in the background` | |
| `terminal: accepts no output, the codes could still be visible` | |
| `terminal: closed` | during the display |
| `the QR codes cannot be created` | |
| `the window has 80 x 20 characters, the QR codes need 45 x 24` | also with `0 x 0` if the size is unknown |
| `this terminal cannot show QR codes, use -file` | `TERM` is `dumb` or empty |
| `the invitation is too large for QR codes, use -file` | more than 64 parts |

### 14.4 QR codes

The text is shown as a sequence of small QR codes, because a camera reads a large one from a
screen only rarely. One part is

```
bokpart1:ID:I/N:TEXT
```

- `ID`: 4 random characters of the alphabet in section 13.4, new for each display.
- `I` and `N`: decimal without leading zeros, `1 <= I <= N <= 64`.
- `TEXT`: 84 characters of the invitation, in the last part 1 to 84. The parts joined in order
  are the text `bokinv1:...`.
- There is no check sum. The signature covers the content.

Every part is a QR code of version 5 with error correction level L. It has 37 modules and a
margin of 4, and is drawn as in section 13.7 with 45 columns and 23 lines. The longest part
has 104 characters, 106 fit.

**Display** on the terminal, not on stdout:

1. Switch to the alternate screen (`ESC [?1049h`), hide the cursor, clear.
2. Draw one part for 200 ms, then the next one, and begin again after the last. Each drawing
   begins at the top left and writes no line break behind the last line, so nothing
   scrolls. Line 24 shows `Scan this with the app. Enter ends it.`
3. End after Enter or `q`, after 5 minutes, or after a signal. Other keys are ignored, because a new
   invitation means a new certificate.
4. Overwrite all lines with spaces, then clear, show the cursor and leave the alternate screen.
   Some terminals keep what they clear, and this way they keep only spaces.

If the window becomes too small meanwhile, the codes are erased, and `The window is too small.`
stands there until it is large enough again. The display ends with an error and exit code 1 if
the program is no longer in the foreground, if the terminal is closed, or if it accepts no output
until the time is over. The 5 minutes also count while the computer sleeps. A terminal that accepts
no output does not delay the end by a signal by more than a few seconds. Output that it has not
accepted by then is thrown away, so that the codes do not appear later.

**A receiver** collects parts with the same `ID` and `N` in any order and ignores repeated
ones. A part with another `ID` or `N` begins a new collection. If the joined text is refused
with `format`, it discards the collection. It then shows the error and only begins again when
the user asks for it, because the camera would otherwise read the same codes at once and the
message would vanish. It also accepts a single QR code with the whole text.

### 14.5 Function of the library

```c
/* Opens an invitation to join a network. scanned is 1 if the text comes directly from the
 * camera, otherwise 0, and it must be encrypted then. password is NULL if there is none.
 * known_ca as for bok_enroll_open. Returns JSON with private keys. */
char *bok_invite_open(const char *invitation, int scanned, const char *password, const char *known_ca);
```

- The result is that of `bok_enroll_open`. `ca_check` need not be compared, because the camera
  or the password takes its place.
- Codes: those of section 14.2, and `internal`.
- `bok_version` has the additional field `"invite": 1`. If it is missing, the library has no
  invitations.
- `BOK_INTERFACE` stays 1 (section 12.2). The function does not depend on the state of the
  node, as in section 13.9.

**What the app has to do**

- Pass `scanned` 1 only for a text from its own camera view. Everything else is 0: files,
  pasted and shared texts, and pictures from a gallery.
- **Find the network.** Open the invitation without `known_ca` first, which also shows errors
  of the text and the password. Then open it with the stored `ca` of each network, one after the
  other. `other_ca` means: not this one. If `known` is true, the settings of this network can be
  replaced. If several networks fit, let the user choose. A stored CA that has expired is accepted.
- If none fits, it is a new network. If one with the same name exists, say that it is a different one.
- Before joining, show the name of the network, the routes and the warnings, and ask. Say
  that an invitation must come directly from the administrator.
- For a known network, compare `created` with the stored time as in section 13.9, and the name
  and networks of the certificate with the stored ones. If name or networks differ, show both
  and ask: every member could pass on an invitation of his own, and then knows the key of this
  phone.
- Pass the result through `bok_check` as in section 13.9, and never store one that it refuses.
- Do not store the invitation, and forget the collected parts when the page is left.

### 14.6 Secrets

`HideKeys` (section 4.4) also replaces `bokinv1:` and what follows, by the rule for
`bokstate1:`, and `bokpart1:` with everything up to the next white space, quotation mark,
backtick or backslash, by `bokpart1:(hidden)`. The latter has no exception for a port, because
the text behind the first colon is not the secret. The password has no form that could be
recognised, so it is only ever written to the terminal.

### 14.7 Required tests

- Formats: an implementation of the independent suite, written from this section, opens what
  the program creates, and the library opens what that implementation creates. All prefixes and
  changed bytes of a text give an error.
- Every row of the tables of checks and errors.
- Attacks: open text from a file, foreign CA of the same name with and without `known_ca`,
  reply used as an invitation and the reverse, wrong password.
- Display with a pseudo terminal: the parts read back from the drawings, their order and size,
  the end by Enter, by a signal and by time, a window that becomes too small, and only spaces
  left at the end. A unit test may shorten the 5 minutes.
- No private key, network key, invitation or password in stdout, stderr or a file, also if the
  program was killed during the display. A part with an `ID` of four digits is hidden as well.
- Addresses: first phone, next one, end of the network, both IP versions, renewal, equal
  `NotBefore`, name of a node, certificates of an earlier CA.
- Settings from the example configurations for a node, a lighthouse and a relay, and with IPv6.
  A phone with the derived settings and an invitation reaches the network.
