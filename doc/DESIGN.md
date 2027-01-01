# Bok implementation design

Author: Albert 'Tigr' Zenkoff
Status: Reviewed
Date: 2026-12-31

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
cmd/bok/update*.go         "bok update" (section 17.5)
cmd/bok/collisions.go      warnings about equal names and missing groups in both (15.13, 16.3)
cmd/bok/defaults_*.go      default paths per platform
cmd/bok/notify_linux.go    systemd notification, notify_other.go is empty
cmd/libbok/bok.h           the C interface, written by hand (section 12.1)
cmd/libbok/exports.map     the visible functions (section 6.3)
cmd/libbok/main.go         the exported functions
internal/node/             start, reload, stop, status, warnings, refused values, and changes of
                           the network (sections 18 and 19)
internal/libbok/           the library without its C interface (section 12)
internal/enroll/           formats, codes and checks of enrolment and updates (13, 14, 17)
internal/codec/            wire formats and keys
internal/transport/        socket wrapper and everything with state
internal/config/           the sections bok, bok_names, bok_updates, and the key file
internal/names/            names of hosts (section 15)
internal/resolver/         DNS queries of a phone (section 15.10)
```

| Package | Imports from this project | Imports from Nebula |
|---|---|---|
| `codec` | none | none |
| `transport` | `codec` | `udp`, `config`, `header`, `logging`, `ratelimit` |
| `config` | `codec`, `names`, `transport` (only the type `Settings`) | none |
| `names` | none | `cert` |
| `node` | `config`, `enroll`, `names`, `transport` | `nebula`, `cert`, `udp`, `config`, `commands`, `handshake`, `logging`, `overlay` |
| `enroll` | `codec` | `cert` |
| `cmd/bok` | `codec`, `config`, `enroll`, `libbok`, `node`, `transport` | `nebula`, `cert`, `config`, `localapi`, `commands`, `logging`, `util` |
| `libbok` | `codec`, `config`, `enroll`, `node`, `transport` | `nebula`, `cert`, `config`, `logging`, `overlay`, `util` |
| `cmd/libbok` | `libbok` | none |

Third-party packages: `codec` uses `golang.org/x/crypto/chacha20poly1305`, `enroll` uses the same
and `golang.org/x/crypto/cryptobyte`. `config`, `libbok` and `cmd/bok` use `go.yaml.in/yaml/v3`.
`transport`, `node`, `libbok` and `cmd/bok` use `github.com/rcrowley/go-metrics`. `transport`,
`node`, `libbok` and `cmd/bok` use `golang.org/x/sys`. Only `cmd/bok` uses
`github.com/skip2/go-qrcode` and `golang.org/x/term`. All are already part of Nebula's build, at
the versions in `go.mod`. The tests of `node` also use `github.com/flynn/noise`. With `bok enroll`,
`go-qrcode` and `x/term` become direct requirements there, and `go.sum` does not change.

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
	WatchNetwork bool // for package node, section 19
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
func (t *Transport) Watch(indexes []uint32)   // this and the next one: section 18.1, not concurrently
func (t *Transport) Heard(index uint32) bool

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

	LoadNames func(c *config.C) (*names.Settings, error) // section 15.1
	StateDir  string                                     // section 15.8

	LoadUpdates func(c *config.C) (*config.Updates, error) // section 17.6
	Updates     *UpdateOptions                             // of a phone, section 17.9

	Fetch   bool            // this and the following: sections 15.1 and 15.9
	Lists   names.Lists
	Search  func() []string
	OnLists func()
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

`New` applies the `logging` section, calls `Load`, `LoadNames`, `CheckValues` and `Prepare`, creates
the `Transport`, registers the reload callback, and logs the warnings and `Disguise is active`. This
is the order of steps 2 to 7 in section 5.3, so the messages of the program stay the same.

`Create` sets `udp.WrapListener` and calls `nebula.Main`. On success it registers `bok-status`, and
with `LoadNames` also `bok-names` and the service of a lighthouse. If Nebula panics in this call,
`Create` closes the device and the sockets that were already created and lets the panic continue.
Nebula itself closes them only when it returns an error. After a panic in `Start`, the caller calls
`Control().Stop()`, which closes everything.

Stopping needs no function of its own: `Control().Stop()` and `Control().Wait()`. The program then
calls `Finish`, which waits at most 5 seconds until a lighthouse has stored its names.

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
func (l *Library) StartNames(config, keys, pki, stored string, tunFD, logFD, namesFD int) string // section 15.11
func (l *Library) Wait() string
func (l *Library) Stop()
func (l *Library) Rebind()
func (l *Library) Reload(config, keys, pki string) string
func (l *Library) Status() string // JSON
func (l *Library) Names(config, pki, stored string) string // JSON, section 15.11
func (l *Library) GenerateNetworkKey() string
func (l *Library) GenerateNodeKeys() string // JSON
func (l *Library) EnrollRequest(name, nodeKey string) string      // JSON, section 13.9
func (l *Library) EnrollOpen(state, reply, knownCA string) string // JSON, section 13.9
func (l *Library) InviteOpen(invitation string, scanned bool, password, knownCA string) string // JSON, section 14.5
```

The methods correspond to the C functions in sections 12, 13.9, 14.5 and 15.11. An empty result
means NULL. Each method catches panics itself, so that Go tests can check this and `cmd/libbok` only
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

Since version 1.4.0, steps 2 and 10 also note the tunnel before they call Nebula, if it is watched
(section 18.1).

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
| `watch_network` | `!!bool` | `true` | since version 1.4.0, section 19 |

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
| `FILE:LINE: bok.watch_network: must be true or false` | |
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
bok update [FLAGS]             make an update for a phone, section 17.5
```

| Call | Output | Exit code |
|---|---|---|
| `-help`, `-h` | usage with all flags and subcommands on stdout | 0 |
| `-version` | `bok VERSION (nebula VERSION)` on stdout | 0 |
| `keygen` | one key line on stdout | 0, or 1 if the output cannot be written |
| `enroll` | result on stdout, questions on the terminal | 0, or 1 if no reply was written |
| `network-code` | the CAs and the code on stdout | 0, or 1 without a usable CA certificate |
| `invite` | result on stdout, everything else on the terminal | 0, or 1, section 14.3 |
| `update` | result on stdout, warnings on stderr | 0, 1, 2 or 3, section 17.5 |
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
3. `bokconfig.Load` with `listen.port`, `bokconfig.LoadNames`, then the check of the values in
   section 5.9.
4. Set the default control socket (section 5.5).
5. Create the `Transport` with `metrics.DefaultRegistry`.
6. Register Bok's reload callback (section 5.4). It also applies the `logging` section.
7. Log the warnings and the line `Disguise is active` (section 5.7).
8. Set `udp.WrapListener` to the `Wrap` method of the `Transport` and call `nebula.Main`. With
   `-test`, stop here with exit code 0.
9. Register `bok-status`, `bok-names` and `bok-updates` in `Control.Commands()`. A lighthouse reads the stored
   names and makes its list before step 10.
10. `Control.Start`, register SIGTERM and SIGINT, `localapi.Wire`, start the goroutine that waits
    for a signal, logs `Caught signal, shutting down` and calls `Control.Stop`, notify systemd.
    `Control.ShutdownBlock` is not used, because it registers the signals only in the background:
    one directly after the notification would end the process and leave the control socket.
11. `Control.Wait`, then `Endpoints.Stop` and `Node.Finish`. After a signal, the program waits at
    most 1 second longer than until the state is `StateStopped`, because with `tun.disabled` a
    reader of Nebula can stay behind for ever.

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
7. Call `LoadNames`, also after an error in step 4. The result applies as in section 15.2.

A lighthouse has a second callback behind those of Nebula, which makes the list of names with the
new CAs and block list. There is one callback for all sockets. The `ReloadConfig` method of the
wrapped sockets only forwards.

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

The warnings appear at the start, with `-test`, and after each successful reload. Those about names
are in section 15.13. Version 1.2.0 adds one about the size of the own certificate, section 16.5.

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

`patches/nebula-v1.12.0.patch` changes the nine files listed in A 7 and nothing else:

```diff
--- /dev/null
+++ b/bok.go
@@ -0,0 +1,97 @@
+package nebula
+
+import (
+	"net/netip"
+	"slices"
+
+	"github.com/slackhq/nebula/cert"
+	"github.com/slackhq/nebula/header"
+)
+
+// subtypeBok marks a Control message between two Bok nodes inside their tunnel. A node that does
+// not know it drops the packet before the decryption. It is not in the tables of package header,
+// because Nebula's tests compare them with fixed lists.
+const subtypeBok header.MessageSubType = 0xb0
+
+func isBok(h *header.H) bool { return h.Type == header.Control && h.Subtype == subtypeBok }
+
+// BokHandler gets these messages. peer is the certificate of the other node in exactly this tunnel,
+// and must not be changed. from are the VPN addresses in it. message is valid only during the call.
+// A reply that is not empty goes back through the same tunnel. The handler runs in the goroutine that
+// reads the socket, so it must not block. It must not call SendBok either: Stop holds the lock of
+// Control while it waits for this goroutine.
+type BokHandler func(peer *cert.CachedCertificate, from []netip.Addr, message []byte) (reply []byte)
+
+// SetBokHandler replaces the handler. Without one, messages are dropped.
+func (c *Control) SetBokHandler(h BokHandler) {
+	c.f.bokHandler.Store(&h)
+}
+
+// SendBok sends a message to a peer, after a handshake if there is no tunnel. It does nothing
+// if the node is not running or the peer is outside of its networks.
+func (c *Control) SendBok(to netip.Addr, message []byte) {
+	c.stateLock.Lock()
+	defer c.stateLock.Unlock()
+	if c.state != StateStarted || !c.f.myVpnNetworksTable.Contains(to) {
+		return
+	}
+	c.f.SendMessageToVpnAddr(header.Control, subtypeBok, to, message, make([]byte, 12), make([]byte, mtu))
+}
+
+// CAPool returns the CAs and the block list that are in force now. It must not be changed.
+func (c *Control) CAPool() *cert.CAPool {
+	return c.f.pki.GetCAPool()
+}
+
+// TestTunnelsInUse sends a test packet through each tunnel with traffic since Nebula's last check of it, which
+// was at most timers.connection_alive_interval ago. A peer that gets it answers, and sends to the address of
+// this node from then on.
+func (c *Control) TestTunnelsInUse() {
+	c.stateLock.Lock()
+	defer c.stateLock.Unlock()
+	if c.state != StateStarted {
+		return
+	}
+	var used []*HostInfo
+	c.f.hostMap.ForEachVpnAddr(func(h *HostInfo) {
+		if h.state.Load()&(stateIn|stateOut) != 0 && !slices.Contains(used, h) {
+			used = append(used, h)
+		}
+	})
+	for _, h := range used {
+		c.f.SendMessageToHostInfo(header.Test, header.TestRequest, h, nil, make([]byte, 12), make([]byte, mtu))
+	}
+}
+
+// CloseTunnelThrough closes a tunnel whose own way no longer works, at both ends. The message goes the way
+// of another tunnel to the same peer, direct or through its relays. Both are named by their local index.
+// Without this, one of the two nodes can make the old tunnel primary again, see shouldSwapPrimary.
+func (c *Control) CloseTunnelThrough(index, other uint32) {
+	c.stateLock.Lock()
+	defer c.stateLock.Unlock()
+	old, h := c.f.hostMap.QueryIndex(index), c.f.hostMap.QueryIndex(other)
+	if c.state != StateStarted || old == nil || h == nil || old == h || old.vpnAddrs[0] != h.vpnAddrs[0] {
+		return
+	}
+	remote := h.GetRemote()
+	if !remote.IsValid() {
+		old.remote.Store(nil)
+		for _, relay := range h.relayState.CopyRelayIps() {
+			old.relayState.InsertRelayTo(relay)
+		}
+	}
+	c.f.sendTo(header.CloseTunnel, 0, old.ConnectionState, old, remote, nil, make([]byte, 12), make([]byte, mtu))
+	c.f.closeTunnel(old)
+}
+
+func (f *Interface) handleBok(hostinfo *HostInfo, message []byte, rxc *rxContext) {
+	h := f.bokHandler.Load()
+	if h == nil || *h == nil {
+		return
+	}
+	reply := (*h)(hostinfo.GetCert(), slices.Clone(hostinfo.vpnAddrs), message)
+	if len(reply) == 0 || len(reply)+header.MaxOverhead > len(rxc.scratch) {
+		return
+	}
+	f.send(header.Control, subtypeBok, hostinfo.ConnectionState, hostinfo, reply, rxc.nb, rxc.scratch[:0])
+}
--- a/interface.go
+++ b/interface.go
@@ -114,6 +114,8 @@
 
 	conntrackCacheTimeout time.Duration
 
+	bokHandler atomic.Pointer[BokHandler]
+
 	ctx     context.Context
 	writers []udp.Conn
 	queues  []tio.Queue
@@ -660,7 +662,7 @@
 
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
 
--- a/outside.go
+++ b/outside.go
@@ -54,7 +54,7 @@
 	}
 
 	// Check before processing to see if this is a expected type/subtype
-	if !h.IsValidSubType() {
+	if !h.IsValidSubType() && !isBok(h) {
 		f.messageMetrics.RxInvalid(1)
 		if f.l.Enabled(context.Background(), slog.LevelDebug) {
 			f.l.Debug("Unexpected packet received", "from", via)
@@ -178,6 +178,10 @@
 		f.closeTunnel(hostinfo)
 
 	case header.Control:
+		if isBok(h) {
+			f.handleBok(hostinfo, out, rxc)
+			return
+		}
 		f.relayManager.HandleControlMsg(hostinfo, out, f)
 
 	default:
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
 
--- /dev/null
+++ b/handshake/bok.go
@@ -0,0 +1,56 @@
+package handshake
+
+import (
+	"fmt"
+	"math"
+	"strconv"
+
+	"github.com/slackhq/nebula/cert"
+	"github.com/slackhq/nebula/header"
+)
+
+const (
+	tagLen  = 16
+	sealLen = 52 // the envelope of Bok
+
+	everywhereLen = 1232 // fits through every line on which IPv6 works
+	piecesLen     = 1452 // an ordinary line of 1500 bytes without the headers of IPv6 and UDP
+	receiveLen    = 9001 // udp.MTU
+)
+
+// DatagramLen returns the length of the longest datagram that contains the certificate: the second
+// message of a handshake, on its way through a relay. Nobody else may use the certificate meanwhile.
+func DatagramLen(c cert.Certificate) (int, error) {
+	b, err := c.MarshalForHandshakes()
+	if err != nil {
+		return 0, err
+	}
+	payload := MarshalPayload(nil, Payload{
+		Cert:           b,
+		InitiatorIndex: math.MaxUint32,
+		ResponderIndex: math.MaxUint32,
+		Time:           math.MaxInt64,
+		CertVersion:    uint32(c.Version()),
+	})
+	message := header.Len + 2*len(c.PublicKey()) + tagLen + len(payload) + tagLen
+	return header.Len + message + tagLen + sealLen, nil
+}
+
+// SizeWarning returns a warning if the certificate makes the first packets of a connection too long
+// for some networks, otherwise "".
+func SizeWarning(c cert.Certificate) string {
+	n, err := DatagramLen(c)
+	if err != nil || n <= everywhereLen {
+		return ""
+	}
+	effect := fmt.Sprintf("Some lines take only %d, and there this node may not connect.", everywhereLen)
+	if n > piecesLen {
+		effect = fmt.Sprintf("Above %d they can be sent in pieces, and where these are dropped, this node never connects.", piecesLen)
+	}
+	if n > receiveLen {
+		effect = fmt.Sprintf("Nodes with default settings receive at most %d, so this node may not connect to any of them.", receiveLen)
+	}
+	return fmt.Sprintf("the certificate %s is large (groups: %d, networks: %d). The first packets of a connection have up to %d bytes. %s "+
+		"Use fewer or shorter groups, or fewer networks.",
+		strconv.QuoteToASCII(c.Name()), len(c.Groups()), len(c.Networks())+len(c.UnsafeNetworks()), n, effect)
+}
--- /dev/null
+++ b/cmd/nebula-cert/bok.go
@@ -0,0 +1,34 @@
+package main
+
+import (
+	"bytes"
+	"fmt"
+	"io"
+
+	"github.com/slackhq/nebula/cert"
+	"github.com/slackhq/nebula/handshake"
+)
+
+// checkSize warns about a new certificate that is too large for some networks. It returns an error
+// for one that no node can read, so that it is not written.
+func checkSize(crts []cert.Certificate, errOut io.Writer) error {
+	for _, c := range crts {
+		b, err := c.MarshalPEM()
+		if err != nil {
+			return fmt.Errorf("error while marshalling certificate: %s", err)
+		}
+		// The scanner of a node accepts less than the parser.
+		scanner := cert.NewPEMScanner(bytes.NewReader(b))
+		scanner.Scan()
+		if err = scanner.Err(); err == nil {
+			_, _, err = cert.UnmarshalCertificateFromPEM(scanner.Bytes())
+		}
+		if err != nil {
+			return fmt.Errorf("refusing to write a certificate that nobody can read, probably because it is too large: %s", err)
+		}
+		if warning := handshake.SizeWarning(c); warning != "" {
+			fmt.Fprintln(errOut, "Warning:", warning)
+		}
+	}
+	return nil
+}
--- a/cmd/nebula-cert/sign.go
+++ b/cmd/nebula-cert/sign.go
@@ -383,6 +383,10 @@
 		return fmt.Errorf("invalid version: %d", version)
 	}
 
+	if err := checkSize(crts, errOut); err != nil {
+		return err
+	}
+
 	if !isP11 && *sf.inPubPath == "" {
 		if !isStdio(*sf.outKeyPath) {
 			if _, err := os.Stat(*sf.outKeyPath); err == nil {
```

`TestTunnelsInUse` and `CloseTunnelThrough` in `bok.go` belong to section 18. Section 16.6 describes
`handshake/bok.go` and the two files in `cmd/nebula-cert`.

When Nebula is upgraded, also check that `Shutdown` is still the only method that Nebula
looks for on a socket by type assertion, that tunnel data is still not read after it
was written, and that type and subtype of the messages in `bok.go` still have no other meaning.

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
| `bok enroll`, `bok network-code`, `bok invite`, `bok update` | for Linux. They have to compile for the other systems and are not tested there |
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
| 7 | `nebula-cert`, unchanged until 1.1.0, with a warning from 1.2.0 on | 6.2, 16.6 |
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
| 7.5 | names of hosts | 15 |
| 7.6 | groups for display, large certificates | 16 |
| 7.8 | changes of the network | 18 |
| 7.9 | changes of the network on Linux | 19 |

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
 * returned text belongs to the caller, who releases it with bok_free. Later versions can add fields
 * to the JSON objects without a new BOK_INTERFACE, so ignore unknown ones.
 *
 * All functions may be called from any thread. bok_start, bok_start_names, bok_stop, bok_check,
 * bok_reload, bok_names, bok_enroll_request, bok_enroll_open and bok_invite_open take noticeable
 * time, bok_wait blocks until the node ends, and bok_update_wait until something happens, so none
 * of them belongs on a user interface thread. */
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

/* Starts a node like bok_start, which also fetches the names of hosts. names is the text that
 * bok_names returned in "stored" for this network, or NULL. names_fd is one end of a pair of
 * sockets (AF_UNIX, SOCK_SEQPACKET). It belongs to the library from this call on, also after an
 * error. -1 means that the node answers no lookups. */
char *bok_start_names(const char *config, const char *keys, const char *pki, const char *names,
                      int tun_fd, int log_fd, int names_fd);

/* Waits for the end of the node that is starting, running or stopping now. Without one it
 * returns at once. Returns the reason if this node, or without one the node started last,
 * has ended because of an error, otherwise NULL. */
char *bok_wait(void);

/* Stops the node. Returns when everything is closed. Harmless at any time. */
void bok_stop(void);

/* To be called after a change of the network. Connections that no longer work are replaced.
 * Harmless without a node and without a change. Returns at once. */
void bok_rebind(void);

/* Replaces the configuration of the running node. Returns NULL on success, otherwise an
 * error text. A refused configuration changes nothing. */
char *bok_reload(const char *config, const char *keys, const char *pki);

/* State of the node as JSON. */
char *bok_status(void);

/* The known hosts as JSON. With config, pki and names as for bok_start_names it does not depend on
 * a node, and pki may leave out the key. If all three are NULL or empty, it is the state of the
 * node that is running or was the last to run, or the code "no_names" if that one was not started
 * with bok_start_names. */
char *bok_names(const char *config, const char *pki, const char *names);

/* Tells the running node which settings it uses and lets it ask for updates. To be called after
 * each start, and again when ask or problem has changed. used, seen and problem_with are times as
 * in "created", or NULL. ask is 1 if the user allows updates, otherwise 0. problem is NULL or
 * says why the update of the time problem_with is not in use. Returns NULL or an error text. */
char *bok_update_begin(const char *used, const char *seen, int ask,
                       const char *problem, const char *problem_with);

/* Waits for the next event of the node and returns it as JSON. Returns NULL when the node ends, and
 * at once without one. An update contains private keys. */
char *bok_update_wait(void);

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
{"bok": "0.2.0", "nebula": "1.12.0", "interface": 1, "enroll": 1, "invite": 1, "names": 1, "update": 1}
```

`enroll` is the version of the formats in section 13. If it is missing, the library has no
enrolment. `invite` says the same about section 14, `names` about section 15 and `update` about
section 17.

**bok_check**, valid configuration:

```json
{
  "certificate": {"name": "phone", "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z", "fingerprint": "77aa..."},
  "networks": ["10.20.30.7/24"],
  "unsafe_routes": [{"route": "192.0.2.0/24"}],
  "mtu": 1300,
  "dns": {"servers": ["10.20.30.1"], "search_domains": ["example.com"], "match_domains": ["example.com"]},
  "names": {"zones": ["bok"], "servers": ["10.20.30.1"], "search_domains": ["bok", "example.com"], "hosts": []},
  "updates": false,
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
- `names` and `fingerprint` are described in section 15.11.
- From version 1.2.0 on, `certificate` also has `groups` and `groups_cut`, section 16.2.
- From version 1.3.0 on, `updates` is true if the settings allow updates, that is with `fetch: true` in
  `bok_updates` (section 17.6), otherwise false.
- `warnings` contains those of sections 5.7, 12.7 and 15.13 as texts.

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
  ],
  "names": {"hosts": 12, "changed": 3}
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
| `bok_start`, `bok_start_names` | starts | error | error | error |
| `bok_stop` | returns at once | the start is undone, returns afterwards | stops | waits for the end |
| `bok_wait` | returns the last result at once | waits | waits | waits |
| `bok_reload` | error | error | reloads | error |
| `bok_rebind` | nothing | nothing | calls `RebindUDPServer` and `Node.Rebind` (sections 15.9 and 18) | nothing |
| `bok_status` | `stopped` | `starting` | `running` | `stopping` |

`bok_version`, `bok_check`, `bok_names` with arguments, `bok_generate_*`, `bok_enroll_*`,
`bok_invite_open` and `bok_free` do not depend on the state.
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
   anything else reads it. A syntax error is left to the next step. Then `ParseSection` and
   `ParseNames`, then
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
| `bok.watch_network` | none. Its value is checked. The app calls `bok_rebind` instead |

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
| `-cert FILE` | existing certificate of this phone. No new one is signed. In the record of `bok update` (section 17.5) the first one counts | |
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
- Warnings of the check of the template appear before the question as `Warning: TEXT`. From version
  1.2.0 on, there are two more: for a phone without groups although others have some (section 16.3),
  and for a certificate that is too large (section 16.5).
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
| `NAME: not the private key of a CA` | also `not a certificate of Nebula`, `certificate N is not usable`, `more than one certificate` (also for `-cert` with certificates of different nodes), `more than four certificates` |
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
- From version 1.2.0 on, `Groups:    none` is followed by a warning if other phones have groups,
  section 16.3.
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
| `bok` | that of the node without `key_file`, `public_addrs` and `watch_network`, otherwise an empty mapping |
| `lighthouse.hosts` | that of the node. If it is a lighthouse itself, also its own VPN addresses |
| `static_host_map` | the entries for lighthouses and relays. If the node is a lighthouse or relay with `bok.public_addrs`, also one for each of its own VPN addresses with these, and with `listen.port` for those without a port |
| `static_map.network` | if set, and one of these entries contains a host name |
| `relay.relays` | that of the node. If it has `relay.am_relay`, also its own VPN addresses |
| `listen.host` | `"::"` if one of these entries contains an IPv6 address, or a host name and `static_map.network` is set to something other than `ip4`, which is Nebula's default. Otherwise the phone could not reach it |
| `tun.mtu`, `cipher`, `pki.blocklist` | if set |
| `bok_names` | that of the node without `enabled`, section 15.13 |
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
If somebody else could have seen the codes, first block this certificate on all lighthouses, then change the network key.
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

## 15. Names

Purpose, choices and threats are in ARCHITECTURE.md section 7.5. In this section, *phone* is a node
that fetches the list and answers lookups, *lighthouse* a node that hands out the list. A
*certificate* is that of a node, never of a CA.

### 15.1 Packages

```
internal/names/     lists, rules for names, messages, both ends of the exchange
internal/resolver/  packets and DNS messages on the phone, the wrapped tun device
```

| Package | Imports from this project | Imports from Nebula |
|---|---|---|
| `names` | none | `cert` |
| `resolver` | `names` | `iputil`, `overlay`, `overlay/tio` |

`config`, `node`, `libbok` and `cmd/bok` import `names`, only `libbok` imports `resolver`.
`resolver` uses `golang.org/x/net/dns/dnsmessage`. `golang.org/x/net` is in `go.mod` as an indirect
dependency at the same version and becomes a direct one. `names` has no goroutines, timers, files or
clocks. Both packages convert a length from outside to `int` only after it was compared as `uint32`,
because `int` has 32 bits on two of the four Android architectures.

```go
package names

const (
	MaxCertificate = 4096       // bytes of one certificate
	MaxList        = 128 << 10  // bytes of a list
	MaxStore       = 256 << 10  // bytes of what a lighthouse stores
	MaxStored      = 256 << 10  // bytes of what a phone stores, before base64
	MaxHosts       = 64         // fixed names
	MaxAddrs       = 8          // of a fixed name, and in one answer
	MaxZone        = 189        // characters
	RequestLen     = 1100
	Grace          = 30 * 24 * time.Hour
)

type Settings struct {
	Enabled bool
	Zone    string // lower case, never empty
	Hosts   []Host // sorted by name
}

type Host struct {
	Name  string // complete, "printer.bok", lower case
	Addrs []netip.Addr
}

func Default() *Settings                           // enabled, zone "bok", no hosts
func CleanName(name string) (string, bool)         // a DNS name in lower case, section 15.2
func CheckZone(zone string) (warn, ok bool)        // after CleanName
func Overlap(a, b string) bool                     // the same name, or one lies below the other

// List is a list of certificates as it was made or received. It is never changed.
type List struct{ /* unexported */ }

func ParseList(data []byte) (l *List, skipped int, err error)
func (l *List) Bytes() []byte
func (l *List) Hash() [32]byte
func (l *List) Len() int                         // number of certificates
func (l *List) Skipped() int                     // number of other entries
func (l *List) Certificates() []cert.Certificate // read again with each call

// Lists are the lists of a phone, by the VPN address of the lighthouse.
type Lists map[netip.Addr]*List

func (l Lists) Marshal(order []netip.Addr) string // section 15.4
func ParseLists(text string) (Lists, error)

// Store is what a lighthouse has seen. It is used by one goroutine.
type Store struct{ /* unexported */ }

func ParseStore(data []byte) (s *Store, skipped int, err error)
func (s *Store) Bytes() []byte
func (s *Store) Certificates() []cert.Certificate
func (s *Store) Add(c cert.Certificate, pool *cert.CAPool) (changed bool, removed []cert.Certificate)
func (s *Store) List(pool *cert.CAPool, now time.Time) (l *List, left []cert.Certificate)

// Table answers questions. It is never changed.
type Table struct{ /* unexported */ }

func NewTable(s *Settings, networks []netip.Prefix, search []string, pool *cert.CAPool,
	lists Lists) *Table
func (t *Table) Lookup(name string, now time.Time) Result
func (t *Table) Hosts(now time.Time) []Entry
// NextChange returns when a certificate begins or ends next.
func (t *Table) NextChange(now time.Time) (next time.Time, ok bool)

type Kind int

const (
	Foreign Kind = iota // not our business
	Known
	Unknown             // ours, but does not exist
)

type Result struct {
	Kind  Kind
	Addrs []netip.Addr // Known, not for a reverse name
	Name  string       // Known, for a reverse name
	Zone  string       // for the SOA record, "" means the root
	IsZone bool        // the name is the zone itself
	Retry bool         // Unknown, but a newer list could contain the name
	Empty bool         // no list at all, so Unknown is not certain
}

type Entry struct {
	Names       []string     // without a dot at the end
	Certificate string       // "" for a fixed name
	Fingerprint string       // "" for a fixed name
	Addrs       []netip.Addr
	Expires     time.Time
	Problem     string

	Begins    time.Time
	Every     []netip.Addr // all addresses in the certificate
	Answered  string       // the name by step 3, "" without one
	Ambiguous bool         // several hosts have this name, also if Problem is "expired"
}

// Answered returns the names under which a certificate with this name would be answered.
func Answered(name, zone string) (names []string, problem string)

// Collisions returns the known certificates that would make a new one ambiguous.
func Collisions(name string, networks []netip.Prefix, known []cert.Certificate, zone string,
	now time.Time) []cert.Certificate

// Displaced returns the known certificates of other hosts whose name would lose an address.
func Displaced(name string, networks []netip.Prefix, known []cert.Certificate, zone string,
	now time.Time) []cert.Certificate

// Answer is the service of a lighthouse. It returns nil for everything that is no request.
func Answer(l *List, request []byte) []byte

// IsReply reports whether a message is a reply at all.
func IsReply(message []byte) bool

// Fetch is one attempt to get the list of one lighthouse. It is used by one goroutine.
type Fetch struct{ /* unexported */ }

func NewFetch(have *List, maxLen int, random io.Reader) *Fetch
func (f *Fetch) Request() []byte // the message to be sent now, the same until Reply accepts one
func (f *Fetch) Reply(message []byte) (state FetchState, l *List)

type FetchState int

const (
	FetchIgnored   FetchState = iota // not the reply to the present request
	FetchMore                        // send Request
	FetchUnchanged                   // finished, the list is still valid
	FetchDone                        // finished, l is the new list
	FetchFailed                      // finished, the lighthouse sent nonsense
)
```

```go
package resolver

type Options struct {
	Servers []netip.Addr // intercepted addresses
	Table   func() *names.Table
	Refresh func(missing bool) <-chan struct{} // section 15.9
	Socket  int          // names_fd, belongs to the Resolver
	Log     *slog.Logger
}

type Resolver struct{ /* unexported */ }

func New(o Options) (*Resolver, error)               // after an error the socket is closed
func (r *Resolver) Wrap(d overlay.Device) overlay.Device
func (r *Resolver) SetMatch(section bool, match []string) // section dns: present, match_domains
func (r *Resolver) ListChanged()                     // tells the app
func (r *Resolver) Close()                           // closes the socket, waits for the goroutines
```

Additions elsewhere:

```go
// config: the section bok_names. Without one, both return names.Default().
func LoadNames(path string) (*names.Settings, error)
func ParseNames(text []byte) (*names.Settings, error)

// node.Options
LoadNames func(c *config.C) (*names.Settings, error) // nil: neither service nor fetching
Fetch     bool        // the node is a phone
StateDir  string      // of a lighthouse, "" means that nothing is stored
Lists     names.Lists // of a phone, may be nil
Search    func() []string // search domains without the zone, called after LoadNames, may be nil
OnLists   func()      // when there is a new list, must not block, may be nil

// node.Node
func (n *Node) Names() *names.Table // nil unless Fetch is set and the names are enabled
func (n *Node) Lists() names.Lists
func (n *Node) Refresh(missing bool) <-chan struct{}
func (n *Node) Lighthouses() (all []Lighthouse, changed uint64) // address, state, certificates
func (n *Node) Rebind()                           // the network has changed, sections 15.9 and 18
func (n *Node) Connected() func(names.Entry) bool // section 15.11
func (n *Node) Finish()                           // section 15.8

// AskedLighthouses returns the addresses that a round asks.
func AskedLighthouses(c *config.C, own []netip.Prefix) []netip.Addr
```

The library sets `LoadNames` and `Fetch` only for `bok_start_names`, the program sets `LoadNames`
always and `Fetch` never. A node can be both, for example a phone with `lighthouse.am_lighthouse`.
Service and fetching do not depend on each other. One handler of the node looks at the kind of the
message.

### 15.2 Settings

A section of its own, `bok_names`, next to `bok`. All options are optional.

```yaml
bok_names:
  enabled: true
  zone: bok
  hosts:
    printer: 192.0.2.10
    camera.bok: [10.20.30.91, "2001:db8::10"]
```

| Option | YAML type | Default | Valid |
|---|---|---|---|
| `enabled` | `!!bool` | `true` | On a lighthouse: hands out the list. On a phone: fetches it and answers lookups |
| `zone` | `!!str` | `bok` | see below |
| `hosts` | mapping, value `!!str` or sequence of `!!str` | empty | at most 64 names with 1 to 8 addresses each |

- **DNS name.** 1 to 253 characters in labels of 1 to 63 characters `a-z`, `A-Z`, `0-9` and `-`,
  separated by dots. A label neither begins nor ends with `-`, and the last one does not consist of
  digits only. `CleanName` changes `A-Z` to lower case. A dot at the end is not allowed. The section
  also refuses a name that the filter for the output would hide as a network key (section 4.4),
  because the filter would not recognise it in lower case.
- **Zone.** A DNS name of at most 189 characters, so that a label of 63 fits in front of it. Refused
  are `local`, `localhost`, `onion`, `invalid`, `arpa`, and every name below one of them, except
  `home.arpa` and names below it. There is exactly one zone.
- **Warning.** `CheckZone` returns `warn` for a zone of one or two labels, except `bok`, `internal`
  and `home.arpa`.
- **Fixed name.** A DNS name. If it is the zone, it means the zone itself. Otherwise one label means
  the name in the zone, and every other name must lie below the zone. No name twice, also not
  `printer` and `printer.bok`. The complete name has at most 253 characters. Unlike names from
  certificates it may have several labels in front of the zone.
- **Address.** `netip.ParseAddr`, `Unmap`, no IPv6 zone, not unspecified, loopback, multicast or
  255.255.255.255. No address twice for one name.

The rules of sections 4.1, 4.2 and 4.4 for files, types, aliases, merge keys, lines and unprintable
options apply. The section may be missing, and it need not be in the same file as `bok`. It is read
directly after the section `bok`, so an error there comes first. The order is: unknown options in
alphabetical order, `enabled`, `zone`, `hosts` sorted by name as written.

| Text after `FILE:LINE: ` | Case |
|---|---|
| `bok_names: must be a mapping` | also for an empty section |
| `bok_names.NAME: unknown option` | |
| `bok_names.enabled: must be true or false` | |
| `bok_names.zone: not a DNS name` | also a wrong type or too long |
| `bok_names.zone: reserved` | |
| `bok_names.hosts: must be a mapping` | |
| `bok_names.hosts: more than 64 names` | |
| `bok_names.hosts: not a DNS name` | also a complete name that is too long. The line leads to the entry, here and below |
| `bok_names.hosts: the name is not in the zone` | |
| `bok_names.hosts: the name appears twice` | line of the second one in the order above |
| `bok_names.hosts: must have 1 to 8 addresses` | also a value that is neither a text nor a list |
| `bok_names.hosts: not a usable address` | also an entry of a list with a wrong type, and an address that appears twice |

`bok_names section in more than one file: FILE, FILE` has no line. Values are not quoted (section
4.4). In the library, `config` takes the place of `FILE`, the code is `config`, and the section is
checked in step 2 of section 12.6 directly after `ParseSection`.

**Reload.** In the program, an invalid section is logged as `The bok_names section cannot be used,
the previous settings stay active` with `error`, and the reload counts as failed. In the library it
is refused. All options take effect with a reload. The app needs a new tun device for some changes,
see `restart_required` in section 15.11.

**Why not in the section `bok`.** 1.0.0 refuses unknown options there. An unknown section is ignored
by program and library 1.0.0, also an invalid one (tested). A template with a mistake therefore
works on phones with 1.0.0 and is refused by 1.1.0. `bok invite` 1.1.0 checks it.

### 15.3 Lists

A list is a sequence of entries without a header, all integers big endian:

```
size  content
1     version of the certificate
2     length of the certificate, 1 to 4096
...   certificate, the binary form of Certificate.Marshal
```

- `Store.List` sorts the entries by their complete bytes, ascending, so lighthouses with the same
  certificates have the same list. The hash of a list is the SHA-256 of its bytes. An empty list is
  valid.
- `ParseList` refuses a list as a whole only if it has more than `MaxList` bytes, or if a length is
  wrong or an entry is not complete. It **skips and counts** an entry with an unknown version, a
  certificate that Nebula cannot read or whose `Marshal` returns other bytes, and a CA. `Bytes` and
  `Hash` still cover it. Neither the order nor duplicates are checked, they have no effect. Reading
  works as in `enroll.parseCertificate`, but allows both curves.
- A `List` keeps only its bytes, because a small hostile certificate needs many times its
  size once it is read.
- Certificates are verified later, by `Store.List` and `NewTable`.

**Newer.** A certificate is *newer* than another one if it has a later `NotBefore`, with the same
one a higher version, and then a greater fingerprint, compared as text.

**Store.** `Add` applies these rules. *Accepted* means that the pool accepts a certificate at its
own `NotBefore`. The clock does not matter.

1. It does nothing for a certificate that is in the store already or is a CA. One with more than
   4096 bytes is not added and returned in `removed`.
2. A certificate *replaces* an older one with the same name, compared without regard to the case of
   ASCII letters, if it contains all addresses of the older one and does not end earlier. If it ends
   earlier, both stay: the node can go back to the older one. If an accepted one in the store
   replaces the new one, the new one is not added. If the new one is accepted, those that it
   replaces are removed.
3. If the store exceeds `MaxStore`, those that are not accepted are removed first, then those with
   the earliest `NotAfter`. If the new one would be among them, only this one is left out. Otherwise
   certificates of different sizes could take turns with every collection. `removed` contains only
   the ones that were removed for this reason.
4. The fingerprints of all certificates in `removed` are remembered, at most 10000. `Add` does
   nothing for them until it gets another pool, which every reload makes, or until the next start.

So a certificate that was blocked, or whose CA was removed, neither keeps out nor removes another
one. A node can go back to its earlier certificate if the later one was stolen. If the later one is
accepted again, both are in the store, and the newer one wins in the table.

`ParseStore` reads the format of a list with the limit `MaxStore`. Entries that it skips are not
kept.

**List of a lighthouse.** `Store.List` takes the certificates that the pool accepts at their own
`NotBefore`, which covers signature, CA, its limits and the block list, and whose `NotAfter` plus
`Grace` has not passed. One that is not valid yet is included. Above `MaxList`, those with the
earliest `NotAfter` are left out and returned. The result of a signature check can be kept as long
as the pool is the same.

So a wrong clock, a CA that is missing for a while or a wrong entry in the block list changes the
list, but removes nothing from what is stored, unless there is no room.

`Store.List` leaves out certificates without regard to names. Above `MaxList`, an ambiguous name can
therefore become one that is answered.

### 15.4 Stored lists of a phone

The text that the app stores: `boknames1:` followed by base64url without padding, decoded strictly
as in section 13.2, but white space is refused. The text has at most 349536 characters, which is
exactly the length for `MaxStored` bytes. Content:

```
size  content
1     number of lighthouses, 0 to 16
      each lighthouse:
1       length of the address, 4 or 16
...     VPN address
4       length of the list, 0 to MaxList
...     list
```

- `Marshal` writes them in the order of `lighthouse.hosts`. A list with which the complete content
  would exceed `MaxStored` is left out, later smaller ones are not.
- `ParseLists` refuses the text as a whole if the form is not exact, bytes follow behind it, an
  address appears twice or `ParseList` fails. An IPv4 address in the form with 16 bytes is not exact.
  The order is not checked.
- The text needs no signature, because each certificate is checked again. It should be stored
  encrypted, because it describes the network.

Test vector: one lighthouse 10.20.30.1 with an empty list has the content `01040a141e0100000000` and
the text `boknames1:AQQKFB4BAAAAAA`.

A text that cannot be read never prevents a start. The log contains `The stored names cannot be
used`, and the phone begins without a list. An empty text is no error. Lists of addresses that are
not in `lighthouse.hosts` are ignored and no longer returned.

### 15.5 Rules for names

`NewTable` takes the certificates of all lists, each one once, and keeps those that the pool accepts
at their own `NotBefore`. The following rules are applied at the time of the question, so no timer
is needed. *Valid* means `NotBefore` - 2 minutes <= now <= `NotAfter`. The 2 minutes are what clocks
may differ (section 3.6): a lighthouse drops the old certificate as soon as it has the new one, and
a phone with a slow clock would have neither. *Past* means `NotAfter` < now <= `NotAfter` + `Grace`.
All others are ignored.

**Step 1, addresses.** Those networks of the certificate count whose address lies in one of
`networks`, the networks of the phone. Without one, the certificate has the problem `address` and
takes no part in the next steps.

**Step 2, owner of an address.** An address belongs to the newest valid certificate that contains
it, whatever its name is. All others lose it. A certificate that has lost all of its addresses has
the problem `replaced` and takes no part in the next step.

**Step 3, names of a certificate** (`Answered`). N is the result of `CleanName`, S the zone. The
first row that fits applies:

| N | Names | Problem |
|---|---|---|
| is no DNS name | none | `characters` |
| its first label is `localhost`, `wpad` or `isatap` | none | `reserved` |
| ends in `.S`, with one label in front of it | N | |
| has one label | N.S | |
| everything else | none | `dots` |

N.S never has more than 253 characters, because a zone has at most 189. A certificate named
`desk.lab` therefore gets no name, and `desk.lab` is `Foreign`.

**Step 4, result for a name**

1. A fixed name counts alone.
2. Otherwise take the newest *valid* certificate with this name. Without one, the name does not
   exist.
3. If another certificate with this name, valid or past, has no address in common with it, the name
   is *ambiguous* and does not exist. All addresses in the certificates count here, not only those
   left by step 2.
4. Otherwise the result are the addresses that step 2 has left to the certificate of point 2.

| Case | Result |
|---|---|
| renewal with the same address, both valid | the new one, the old one is replaced |
| `backup` was dismantled, its address now belongs to the newer `guest` | `backup.bok` does not exist, the reverse lookup returns `guest.bok` |
| NAS 10.20.30.5, and a phone 10.20.30.7 with the same name | ambiguous, whichever is newer. `nas.bok` is `Unknown` |
| the same, the certificate of the NAS expired 29 days ago | ambiguous |
| the same, 31 days ago | the phone |
| `nas` got a new certificate for another address | ambiguous, until the old one is blocked or has been expired for 30 days |
| versions 1 and 2 of one node | the addresses of the newer one, as they have one in common |

**Lookup.** The name is compared without regard to the case of ASCII letters and without a dot at
its end. The first row that fits applies:

| Name | Result |
|---|---|
| root | `Foreign` |
| reverse name of a known address, see below | `Known` |
| other reverse name inside of the VPN, see below | `Unknown` |
| exists by step 4 | `Known` |
| is the zone or lies below it | `Unknown` |
| is X.D, where D is one of `search` and X is the zone or lies below it | `Unknown` |
| everything else, also every name without a dot, known or not | `Foreign` |

- `Zone` is the zone if the name is the zone or lies below it, otherwise "". This applies to `Known`
  as well.
- `search` are the search domains of section 15.11 without the zone.
- `Retry` is true if the result is `Unknown` and `Answered` could return this name for some
  certificate: exactly one label in front of the zone, a valid one and none of the reserved ones.
- `Empty` is true if the phone has not even an old list of a lighthouse. An empty list counts as a
  list.

**Reverse names.** For a name that ends in `in-addr.arpa`, take the up to 4 labels in front of it,
from the right, as long as they are numbers from 0 to 255 without leading zeros. For `ip6.arpa`, up
to 32 single hexadecimal digits. They form the beginning of an address. The name is inside of the
VPN if this beginning lies completely in one of `networks`, whatever other labels stand in front,
and also for `b._dns-sd._udp.0.30.20.10.in-addr.arpa`. An address is known if it is written
completely, without other labels in front, and belongs to an entry of `Hosts` with at least one
name: the first fixed name that has it, also outside of the networks, otherwise the certificate that
owns it by step 2. The result is the first name of this entry.

**Hosts** returns the fixed names, then the certificates, each sorted by the first name, those
without a name last by the name in the certificate and the fingerprint. `Names` contains only names
that lead to this entry by step 4, so it has at most one element. `Addrs` are those of step 1. Left
out are certificates that are neither valid nor past, and those with an address that belongs by step
2 to another certificate with the same name in the certificate (case ignored) or with the same
answered name. So `nas` disappears once the node was renewed as `nas.bok` with the same address.
`Problem` is the first that applies: `expired` for a past one, `address`, `replaced`, that of step
3, `ambiguous`, `replaced` once more if its names lead to another entry, for example a fixed name, or
"".

**Collisions** returns the certificates in `known` that are not expired longer than `Grace`, share
an answered name with the new one, and have no address in common with it.

**Displaced** looks for hosts with another answered name that own an address of the new certificate,
by step 2 among the certificates in `known` that are not expired longer than `Grace`. It returns the
newest certificate of each such name, unless this one has none of these addresses any more.

### 15.6 The message in the tunnel

The patch adds the new file `bok.go` to the package `nebula` and changes two others:

```diff
--- a/interface.go
+++ b/interface.go
@@ -114,6 +114,8 @@
 
 	conntrackCacheTimeout time.Duration
 
+	bokHandler atomic.Pointer[BokHandler]
+
 	ctx     context.Context
 	writers []udp.Conn
 	queues  []tio.Queue
--- a/outside.go
+++ b/outside.go
@@ -54,7 +54,7 @@
 	}
 
 	// Check before processing to see if this is a expected type/subtype
-	if !h.IsValidSubType() {
+	if !h.IsValidSubType() && !isBok(h) {
 		f.messageMetrics.RxInvalid(1)
 		if f.l.Enabled(context.Background(), slog.LevelDebug) {
 			f.l.Debug("Unexpected packet received", "from", via)
@@ -178,6 +178,10 @@
 		f.closeTunnel(hostinfo)
 
 	case header.Control:
+		if isBok(h) {
+			f.handleBok(hostinfo, out, rxc)
+			return
+		}
 		f.relayManager.HandleControlMsg(hostinfo, out, f)
 
 	default:
```

```go
// bok.go
const subtypeBok header.MessageSubType = 0xb0 // with the type header.Control

type BokHandler func(peer *cert.CachedCertificate, from []netip.Addr, message []byte) (reply []byte)

func (c *Control) SetBokHandler(h BokHandler)
func (c *Control) SendBok(to netip.Addr, message []byte)
func (c *Control) CAPool() *cert.CAPool
```

- `peer` is the certificate of the peer, for updates since version 1.3.0 (section 17.8). `from` are all
  VPN addresses in it. The tunnel has been authenticated and the message decrypted. `message` is valid only during the call. A reply that is not empty goes back
  through the same tunnel, also through a relay. A message without a handler is dropped.
- The handler runs in the goroutine that reads the socket. It must not block, and **must not call
  `SendBok`**: that takes the lock of `Control`, which `Stop` holds while it waits for this
  goroutine.
- `SendBok` starts a handshake if there is no tunnel, and Nebula keeps the message until its end. It
  does nothing unless the node is running and the address lies in one of its networks.
- `CAPool` returns the CAs and block list in force. A reload replaces the pool, and nobody changes
  it.
- Package `header` stays unchanged: Nebula's `TestTypeMap` compares its tables with a fixed list.
- Type and subtype can get a meaning in a later Nebula. This has to be checked at every upgrade.

Section 6.1 contains the complete patch. The packets belong to the class "anything else" in
section 2.2 and are sealed.

### 15.7 Request and reply

Integers are big endian. A receiver drops without a reply or log entry what does not fit.

```
offset  size  request                          reply
0       1     version, 1                       version, 1
1       1     kind, 1                          kind, 2
2       8     number, random                   number of the request
10      4     offset                           offset of the part
14      32    hash of a list, or zeros         hash of the present list
46      4     zeros, ignored                   length of the present list
50      ...   zeros, ignored                   part of the list
```

A request has at least 50 bytes. The phone sends at most M = `min(RequestLen, max_datagram - 116)`
bytes: with two Nebula headers and tags for a relay (64) and the envelope (52), the datagram stays
within `max_datagram`.

**The length is random,** because datagrams of nearly the same size directly after each start would
be a sign for an observer (goal 2 in ARCHITECTURE 2.2). Each new request draws it from
`crypto/rand`, evenly distributed. A repetition is the same request.

| Request | Length |
|---|---|
| the first of an attempt, with a list from this lighthouse | 51 to 350, since the usual reply is "unchanged" and short |
| the first without a list | 300 to M |
| every further one | 600 to M |

M is also the upper limit of the first row. If it is less than a lower limit, that one is M / 2, but
at least 51. With 50 bytes there would be no room for a part: a changed list would come without its
beginning, the phone would ask for it with the new hash and the offset 0, and that means
"unchanged".

**Answer.** H is the hash and L the length of the present list, n the length of the request.

| Request | Reply |
|---|---|
| hash is H, offset 0 | offset 0, no part: unchanged |
| hash is H, offset 1 to L - 1 | same offset, `min(L - offset, n - 50)` bytes from there |
| hash is H, offset L or more | same offset, no part |
| other hash | offset 0, the first `min(L, n - 50)` bytes |

So a reply is never longer than its request, and a lighthouse remembers nothing. If the list changes
during a transfer, the reply has another hash and the offset 0, and the phone begins again. A new
phone causes this itself if its transfer takes long, because its certificate comes into the list
within 10 seconds.

**Fetch.** The first request has offset 0 and the hash of the list that the phone has from this
lighthouse. Without one it has zeros. `Reply` checks in this order:

1. Version, kind, at least 50 bytes and the number of the present request. Otherwise `FetchIgnored`.
2. The phone has a list, nothing was received so far, the hash is that of the list:
   `FetchUnchanged`. Zeros in a reply have no special meaning.
3. Length above `MaxList`: `FetchFailed`.
4. Another hash than that of the transfer in progress, or none in progress: begin a new one. With an
   offset other than zero, and at the fourth beginning, the result is `FetchFailed`.
5. The offset must be the number of bytes received, and the part must have exactly as many bytes as
   the table above says for n, the length of the request. Otherwise `FetchFailed`. So a lighthouse
   cannot draw out the transfer.
6. Complete: the SHA-256 must be the hash, and `ParseList` must accept the list. Then `FetchDone`,
   otherwise `FetchFailed`. Not complete: `FetchMore`, with a new number, the hash and the new
   offset.

A reply that is too late has the number of an earlier request and is ignored. A list of `MaxList`
bytes takes about 165 requests, at least 125 and at most 239. With the smallest `max_datagram` it is
about 445, at least 320 and at most 728. At 250 ms each, the usual numbers are 41 and 111 seconds.
An attempt ends after 120 seconds, so with the smallest `max_datagram` a full list does not arrive
if a round trip takes much longer than 250 ms. 700 nodes with the usual 183 bytes and the 3 bytes in
front of each fit.

### 15.8 Lighthouse

A node hands out a list if `lighthouse.am_lighthouse` and `bok_names.enabled` are true. A change of
`enabled` by a reload applies at once, one of `am_lighthouse` with the next start.

- **Collecting.** At the start, then every 10 seconds: `Add` for the certificates of all tunnels
  (`Control.ListHostmapHosts(false)`) and the own one (`Control.GetCertByVpnIp` for the first own
  address). After that, and after each reload, `List` with the present pool and time. If the hash
  has changed, the new list replaces the old one through an `atomic.Pointer`. With `enabled: false`
  nothing is collected and the file stays as it is. Certificates of the same name are looked for
  only after a new list and when a certificate begins or ends. The first list is made before the
  node starts, and that of a reload before the reload ends. The file is written in the goroutine of
  the collection, so a slow disk delays neither.
- **Handler.** `Answer` with the present list, for every peer.
- **Versions.** Nebula has only the certificate that a peer used in the handshake, and of its own
  only the default one. Addresses that are only in the certificate of the other version are missing
  in the list.
- **File** `names` in `StateDir`, mode 0600: the 10 bytes `boknames1` and a line break, then
  `Store.Bytes`. It is written after a change of the store: `names.new` is removed, created with
  `O_EXCL`, flushed and renamed, and the directory is flushed. If this fails, it is tried again with
  the next collection. It is written once more when the node ends, so that nothing is lost that a
  reload has collected. The file is read once at the start, only as a regular file of at most
  `MaxStore` + 10 bytes. It is opened with `O_NOFOLLOW` and `O_NONBLOCK`, and its type is checked
  afterwards, because `bok invite` reads it as root from a directory of the service. If it cannot be
  used as a whole, it is renamed to `names.bad` before the first new one is written.
- **StateDir** is the first entry of the environment variable `STATE_DIRECTORY`, which systemd sets,
  if it is an absolute path. Without it the store is only in memory. The library always has an empty
  one.
- **Package.** `bok.service` gets `StateDirectory=bok` and `StateDirectoryMode=0700`. With
  `ProtectSystem=strict` this directory is writable. `bok.postrm` removes `names`, `names.new`,
  `names.bad` in `/var/lib/bok` and the directory, if it is empty then, with `purge`. After a
  downgrade to 1.0.0 the directory stays.
- **Errors** of the file never stop the node. A panic in the collection is caught and logged as
  `Names are no longer renewed`, and the last list stays. One in the handler counts as a message that
  was dropped and is logged once.

`bok ctl bok-names` prints the table that `NewTable` makes from the own list, networks and settings,
without search domains. Names from certificates are shown with `strconv.QuoteToASCII` and pass
`Clean` one by one. In this order:

```
list: 14 certificates, 2604 bytes, stored in /var/lib/bok/names
printer.bok  192.0.2.10  fixed
nas.bok  10.20.30.5  until 2027-12-01T00:00:00Z
-  10.20.30.9  since 2027-02-01T00:00:00Z  until 2027-12-01T00:00:00Z  problem: ambiguous  name: cam.bok  "cam.bok"  FINGERPRINT
-  10.20.30.7  since 2026-12-01T00:00:00Z  until 2027-12-01T00:00:00Z  problem: ambiguous  name: cam.bok  "CAM"  FINGERPRINT
-  10.20.30.8  until 2027-12-01T00:00:00Z  problem: dots  "desk.lab"  FINGERPRINT
Ambiguous names:
- If a host got a new address, put the fingerprint of its old certificate into pki.blocklist on every lighthouse.
- If two hosts have the same name, sign a new certificate with another name for one of them, install it, and then block its old one in the same way.
```

- One line for each entry of `Hosts`, fields separated by two spaces. Addresses are separated by a
  comma and a space. A hyphen stands for no name and for no address. The complete fingerprint is
  shown only with a problem. The last three lines appear only if a name is ambiguous.
- The entries with a name come first, in the order of `Hosts`. Those of ambiguous names follow, the
  certificates of one name together and the newest first, also an expired one with `problem:
  expired`. They have `since` and `name` in addition. Then all others follow.
- `not stored` replaces `stored in ...` without a file, also after an error while it was written.
  `certificates` and bytes are those of the list handed out.
- With `enabled: false` the only line is `names: switched off`, on a node that is no lighthouse
  `names: this node is no lighthouse`.
- After a panic in the collection, the second line is `names: not renewed any more because of an
  error, see the log`. It is the only one if there is no list at all.
- Nebula's framework offers `-json` for every command. The value is the object `{"hosts": [...]}`
  with the entries of section 15.11, in the two other cases `{"hosts": []}`.

### 15.9 Phone: fetching

Only the library sets `Options.Fetch`. The program 1.1.0 fetches nothing.

**A round** asks the addresses in `lighthouse.hosts`, at most 16, without the own ones, all at the
same time, except one that is still being asked since an earlier round. For each: send the request,
and again the same after 1 and after 3 seconds without an accepted reply. After 7 seconds the
attempt ends as `silent`. An accepted reply starts these times again for the next request. After 120
seconds in total it ends as `failed`.

**A round begins** at the start of the node, by a reload if there is a lighthouse that was never
asked or the names were switched on, without a cause as described below, and by these calls if the
pause since the beginning of the last round is over:

| Call | Condition |
|---|---|
| `Refresh(true)`, for every result with `Retry` | none |
| `Refresh(false)`, for every other result that is not `Foreign` | no list has arrived yet, or the last one more than 1 hour ago |

**An old lighthouse** is one of version 1.0.0. The node takes a lighthouse for old after two
attempts in a row in which it was silent until the end although a request was sent while there was a
tunnel to it, if it has sent no accepted reply since the start. Every other end of an attempt, a
reply, `bok_rebind`, a new start, a reload in which the address was missing and switching the names
off and on set the count back. If the end of an attempt is noticed more than 2 seconds late, the
phone has slept, and nothing follows from the silence. The goroutine looks for the tunnel directly
before it sends, without its lock. This is only a guess: on a bad network, a newer lighthouse can
look the same, so the search never ends.

**The pause** is 30 seconds if one of the present lighthouses has answered since the start, or if a
request of its last attempt was sent through a tunnel. Otherwise it is 8 seconds: no request has got
as far as a lighthouse, for example on a phone without a network. Nebula gives up a handshake after
5.5 seconds and drops the request that waits for it, so a tunnel at the end of the round would prove
nothing. The 8 seconds have to be more than the 7 seconds of an attempt. For a round without a cause,
only the lighthouses count whose lists are missing. A round leaves out a lighthouse that has answered
or got a request less than 30 seconds ago.

**A lighthouse that has sent much data is left out** for 30 seconds for each 16 KiB in the replies
of its last attempt, rounded up, at most 5 minutes, counted from the beginning of that round. If all
are left out, no round begins. So one lighthouse cannot delay the questions to the others. All bytes
count, also if they gave no usable list. Otherwise a hostile lighthouse could keep the phone busy
with a different list, or a broken one, in every round, and any website can cause rounds with names
that do not exist. An unchanged list takes one reply, so 30 seconds stay.

If an attempt with more than 16 KiB gives no list, this pause doubles with each further one, up to 1
hour. Otherwise a phone that nobody uses would fetch data every 10 minutes from a lighthouse that
never sends a complete list, or on a line that is too slow for the list. A hostile lighthouse can
make an idle phone transfer 11 MiB in each direction in a day (simulated), without the doubling 62
MiB. The limit is not higher because an honest lighthouse in a large network on a bad line looks the
same. A complete or unchanged list, `bok_rebind` and a new start end the doubling.

**Rounds without a cause** make sure that a phone without lookups gets its list, too. They begin

- 8 seconds, 30 seconds, 2 minutes and then every 10 minutes after the beginning of the round
  before, as long as no list has arrived since the start from one of the present lighthouses and one
  of them is not old. The same applies to a lighthouse that a reload has added while the names were
  on, until its list has arrived, also if there is a list of another one,
- every 10 minutes if all lighthouses whose lists are missing are old,
- once after `bok_rebind`, if no list has arrived, if that of a lighthouse is missing that a reload
  has added, or if the last one is older than 1 hour. After that, the times start again with 8
  seconds. `bok_rebind` forgets for all lighthouses that they are old, and that requests were sent
  through a tunnel.

A list that is unchanged counts as arrived. One whose transfer broke off does not, although there
were replies: with 25 nodes and 30% loss in each direction, this happened to 10 of 50 phones. None
begins before the end of the pause, or before one of these lighthouses can be asked. A `bok_rebind`
in the pause is not lost: its round begins at the end.

Times are measured with `CLOCK_BOOTTIME`, as in section 3.6. A timer runs only during an attempt and
before a round without a cause. It stands still while the phone sleeps, so a round also ends the
attempts whose time is over. After rounds without a change, 30 seconds are enough: a round of about
1 KB in this time is less than Nebula's own message to each lighthouse every 10 seconds, and it only
happens while somebody asks.

**Waiting.** `Refresh` returns nil if there is nothing to wait for. Otherwise the channel is closed
at the first of these:

- a new table was made
- every lighthouse that is not old has ended its attempt
- 2 seconds have passed since the round *began*

After the first two, a further call returns a new channel, if a lighthouse that is not old is still
being asked and the 2 seconds have not passed. So all queries together wait at most 2 seconds for
one round, also if a program repeats them. In a network with lighthouses of 1.0.0 only, nobody waits
once they are recognised, normally after the second round.

**Replies** are accepted only if `from` contains the address that was asked. The handler compares
this with the attempts in progress first, so that other members cannot fill the channel. It then
copies the message into a channel with 16 places and drops it if this is full. One goroutine does
everything else. It finds the attempt by the number in the reply, because `from` can contain two
addresses of `lighthouse.hosts`.

A list that is `FetchDone` replaces the one of this lighthouse. Then a new table is made and
`OnLists` is called, but not after a reload. `silent` and `failed` leave the old list in place. A reload makes a new table
with the new settings, networks, CAs and block list, and drops the lists of addresses that are no
longer in `lighthouse.hosts`. With `enabled: false` there is no table and no round, and `Refresh`
returns nil. The lists stay in memory, and a reload with `enabled: true` begins a round.

**The first request** leaves directly after the start. Nebula keeps it until the tunnel is up, so
the list comes about 10 ms after the tunnel (section 15.15). Lookups in the first 2 seconds wait for
it.

**A panic** in this goroutine is caught and logged as `Names are no longer renewed` with `error`.
Table and lookups continue, and `Refresh` returns nil from then on. A panic of the handler counts as
a message that was dropped, and is logged once.

### 15.10 Phone: lookups

**Servers.** The addresses that the app sets as DNS servers, and that the library intercepts:

| Section `dns` | Servers |
|---|---|
| missing or not enabled | the first address in `lighthouse.hosts` that is not an own one and lies in a network of the phone |
| enabled | the entries of `dns.nameservers` that lie in a network of the phone or in one of the routes to install, without own addresses |

An empty list means that lookups are off. If `enabled` is false at the start, no packet is examined
until the next start.

**A reload does not change what belongs to the tun device,** because the app replaces the device
only with the next start: the servers, whether the section `dns` counts, `match_domains`, the search
domains and the rule for forged answers. Otherwise a query could go to a server of the old settings
by a rule of the new ones, for example every website to a lighthouse. The own names of the start
stay closed, too: a name that the present table calls `Foreign`, or every name once the names are
switched off, gets SERVFAIL if it is

- the zone of the start or below it,
- the zone followed by a search domain of the start, or below that, such as `nas.bok.example.org`.
  `www.example.org` stays a foreign name,
- a reverse name of an address in the networks of the phone. That of a fixed name outside of them,
  for example of a printer behind a node, becomes a foreign one if the reload removes the fixed
  name.

So a new zone applies at once to what the table knows, and names in the old one do not leave the
phone. CAs, block list, fixed names and lists apply at once.

**Device.** `Wrap` returns a device whose queues take out packets in `Read` and pass on everything
else unchanged, including the information about segments. `Read` may return an empty slice. If the
inner device has `Shutdown`, the wrapper has it, otherwise not. If the inner queue is a
`tio.GSOWriter`, so is the wrapper, but without `USO`, so that every UDP packet to the phone passes
`Write`. Answers are written with `Write` of the first queue, which is safe for concurrent use. A
lock ensures that `Close` does not return during a write of the resolver, and that none follows,
because the number of the descriptor could be reused. `Close` closes the inner device exactly once.
A device with `Shutdown` is woken first and closed after the last write. The others are files of Go,
whose `Close` ends a write that waits, so they are closed first.
Everything that is kept beyond the call, such as waiting and foreign queries, is a copy, since a
packet is only valid until the next `Read`.

**Packets from the phone** to one of the servers:

| Packet | Without the section `dns` | With it |
|---|---|---|
| UDP to port 53, one whole datagram | DNS query | DNS query |
| fragment of UDP, or an IP header that cannot be read | dropped | dropped |
| TCP to port 53 | refused | passed on |
| TCP or UDP to port 853 | refused | refused |
| everything else | passed on | passed on |

*Refused* is the packet of `iputil.CreateRejectPacket`: RST for TCP, for UDP ICMP type 3 code 13,
with IPv6 type 1 code 1. Nothing is sent in reply to an RST. UDP checksums of queries are not
checked, because the kernel may have left them unfinished. A segmented packet (`GSO.Size` not 0) is
split with `tio.SegmentSuperpacket` first.

**Packets to the phone.** Without the section `dns`, a UDP packet from port 53 of a server that
arrives through the tunnel is dropped. No query has left the phone, so it can only be forged.

**Query.** The first row that fits applies. "Empty" is an answer NOERROR without records in the
answer section.

| Query | Reaction |
|---|---|
| shorter than 12 bytes, or an answer (QR is 1) | dropped |
| opcode not 0 | NOTIMP |
| not exactly one question, or it cannot be read | FORMERR |
| class not IN, and the name is not `Foreign` | REFUSED |
| `Known`, reverse name | type PTR: the name. Every other type: empty |
| `Known`, type A or AAAA | the addresses of this family, at most 8, or empty |
| `Known`, any other type, also HTTPS, SVCB and ANY | empty |
| `Unknown`, `IsZone` | empty |
| `Unknown` | see below |
| `Foreign`, but an own name of the start | SERVFAIL |
| `Foreign`, no section `dns` | to the app |
| `Foreign`, section `dns`, `match_domains` is empty, or the name is one of its entries or below one | the packet is passed on unchanged |
| `Foreign`, otherwise | to the app |

- **Refresh.** The first four rows of the table call nothing. After them, every `Known` and every
  `Unknown` without `Retry` calls `Refresh(false)` and does not wait. `Foreign` calls nothing.
- **Unknown with `Retry`.** Call `Refresh(true)`. If it returns a channel, wait for it and ask the
  table again, and repeat this until the name is `Known` or the result is nil. At most 32 queries
  wait, a further one does not.
- **Result of Unknown:** SERVFAIL if `Empty` is true, otherwise NXDOMAIN.
- **Own answers.** Same number, question and RD, with QR and RA 1, AA 0, TTL 60 for all records. If
  the query has an OPT record, the answer has one with the size 8192. Empty answers and NXDOMAIN
  have one SOA record in the authority section: its owner and both names in it are the zone itself,
  or the root if `Zone` is "", serial 1, refresh, retry and expire 3600, minimum and TTL 10. Names are
  compressed. No own answer has more than 512 bytes. FORMERR and NOTIMP consist of the header only,
  REFUSED and SERVFAIL also have the question, and an OPT record under the same condition.
- **IP packet.** From the server to the sender, ports exchanged, TTL 64, one packet without
  fragments also above the MTU, "don't fragment" not set, UDP checksum always calculated. The
  identification of the packet is 0.

**Foreign names.** The resolver has 256 places. Query number i (32 bits, from 0 on, with overflow)
occupies place i mod 256. If the place is still in use, its query gets SERVFAIL first. The place
stores sender, server, number, question and the largest size. An answer for a number that is not in
its place is dropped. No timer is needed. The app may give up query i as soon as it receives i +
256.

The oldest query gives way, not the new one. If the new one were refused, an app could occupy all
places with 256 names whose servers never answer, and end all lookups for 10 seconds at a time. This
way it has to send 256 queries within the time that a normal answer takes.

An answer from the app is passed on if it has 12 to 8192 bytes, QR is 1 and the question is the
same, without regard to case. Its number is replaced by that of the query. Otherwise, also for an
empty one, the answer is SERVFAIL. The largest size is `max(512, S)` if the query has an OPT record
with the size S, otherwise 8192, because Android's resolver then sends no OPT record but has a
buffer of 8192 bytes. In an answer that is passed on, the TTL of every record in all three sections
is at most 60, except in the OPT record, where this field has another meaning. Nothing else in the
records changes. Android keeps answers for the network of the VPN, also when the network below
changes, so a forged one from a hostile WLAN would otherwise live on in mobile data. An answer whose
records cannot be read becomes SERVFAIL, also one with a name that has a pointer beyond the end or
more than 10 pointers. Question and records are checked once more after the changes, since a name
can have a pointer into a TTL. After that, an answer above the largest size is replaced by one with
the question only, NOERROR, TC 1, and an OPT record if the query had one. The following attempt with
TCP is refused, so this lookup fails.

If the app does not accept the query at once (`EAGAIN`) or has closed its end, the answer is
SERVFAIL.

**A panic** while a packet, a waiting query or an answer of the app is handled is caught there. Only
this packet is lost, and `A lookup has failed` is logged once with `error`. Locks are released with
`defer`.

### 15.11 Interface of the library

`BOK_INTERFACE` stays 1. `bok_version` gets `"names": 1`. If it is missing, the library has no
names.

```c
/* Starts a node like bok_start, which also fetches the names of hosts. names is the text that
 * bok_names returned in "stored" for this network, or NULL. names_fd is one end of a pair of
 * sockets (AF_UNIX, SOCK_SEQPACKET). It belongs to the library from this call on, also after an
 * error. -1 means that the node answers no lookups. */
char *bok_start_names(const char *config, const char *keys, const char *pki, const char *names,
                      int tun_fd, int log_fd, int names_fd);

/* The known hosts as JSON. With config, pki and names as for bok_start_names it does not depend on
 * a node. If all three are NULL or empty, it is the state of the node that is running or was the
 * last to run. */
char *bok_names(const char *config, const char *pki, const char *names);
```

```go
func (l *Library) StartNames(config, keys, pki, stored string, tunFD, logFD, namesFD int) string
func (l *Library) Names(config, pki, stored string) string // JSON
```

Both take noticeable time and belong to the functions named at the beginning of `bok.h`. `bok_start`
works as in 1.0.0: it neither fetches nor hands out a list and answers no lookups. `bok_start_names`
with -1 fetches, and no packet is examined. There is no function to change between the two, the app
starts the node again.

**bok_check** gets the field `names`, null if `enabled` is false:

```json
"names": {"zones": ["bok"], "servers": ["10.20.30.1"], "search_domains": ["bok"],
          "hosts": [{"names": ["printer.bok"], "addrs": ["192.0.2.10"]}]}
```

- `zones` always has exactly one entry, the zone. It is the ending of the network for texts.
- `servers` are the DNS servers of section 15.10. If the app starts with lookups, it sets these and
  not `dns.servers`. If the list is empty, it starts with `names_fd` -1 and treats `dns` as before.
- `search_domains`: the zone, then `dns.search_domains` without those that are equal to the zone,
  below it or above it, and without repetitions. Only these may be set. A search domain above the
  zone `dev.example.com` would turn a failed `web.dev` into a name of a host.
- `hosts` are the fixed names, sorted and written as in `bok_names`, never null. The app shows them
  and the zone before it joins a network, because a zone can take over public names.

The field `certificate` of `bok_check` also gets `fingerprint`, in the form of `node` in
`bok_names`, also if `names` is null.

`dns` stays as it is.

**bok_names**

```json
{
  "node": "77aa...",
  "zones": ["bok"],
  "hosts": [
    {"names": ["printer.bok"], "certificate": null, "fingerprint": null, "addrs": ["192.0.2.10"], "expires": null, "problem": null, "connected": null},
    {"names": ["nas.bok"], "certificate": "nas.bok", "fingerprint": "1cd9...", "addrs": ["10.20.30.5"], "expires": "2027-12-01T00:00:00Z", "problem": null, "connected": true},
    {"names": [], "certificate": "desk.lab", "fingerprint": "5f0e...", "addrs": ["10.20.30.8"], "expires": "2027-12-01T00:00:00Z", "problem": "dots", "connected": false}
  ],
  "lighthouses": [{"addr": "10.20.30.1", "state": "current", "certificates": 2}],
  "stored": "boknames1:..."
}
```

- `node` is the fingerprint of the phone's own certificate, with arguments that of `pki`: 64
  hexadecimal digits in lower case, as `bok-cert print` shows it. If the phone has certificates of
  both versions, it is the one that `bok_check` describes. With it the app can check which network a
  result belongs to.
- `zones` as in `bok_check`.
- `connected` is true if there is a tunnel to one of the addresses in the certificate, also to one
  outside of the networks of the phone, and for the own certificate. Otherwise it is false. It is
  null for every fixed name, and for all while no node is running.
- `certificate` passes `clean`. `names` and `addrs` are never null. `addrs` are those of the
  certificate that lie in the networks of the phone.
- `lighthouses` has one entry for each address that a round asks, in the order of
  `lighthouse.hosts`. `state` is that of the last attempt: `asking`, `current`, `silent`, `failed`,
  or `none` without one. `certificates` is the number in its list, 0 without a list.
- `problem` has the values of section 15.5 or null. Unknown values are possible later.
- From version 1.2.0 on, each entry also has `groups` and `groups_cut`, section 16.2.
- `stored` is the text for the next start.

| Call | Result |
|---|---|
| with arguments | The checks of section 12.6 without the network keys, the private key and the routes, with the codes of `bok_check`. `pki` may leave out `key`. An expired certificate of the phone is no error. All states are `none`. `stored` is made from the lists that could be read, `boknames1:AA` without any. It is null only if a text was given and could not be used |
| NULL, node started with `bok_start_names`, state `running` or `stopping` | its present state |
| NULL, after the end of such a node, until the next start | its last state, `connected` null |
| NULL in every other case: no node yet, `starting`, failed start, node started with `bok_start` | `{"code": "no_names", "error": "no node with names"}` |
| `enabled` is false, with arguments or for the node | the same form with `node` and `zones`, but `hosts` and `lighthouses` empty and `stored` null. The app then keeps the text that it has |

One function serves both cases, because the result is the same. A function that only works on a
running node could not show the hosts before the connection, and one that only takes the stored text
could not deliver it.

**bok_status** gets the field `names`, null if the node does not fetch: `{"hosts": 12, "changed":
3}`. `hosts` is the number of entries in `bok_names` with at least one name, `changed` the number of
new lists since the start. If `changed` differs, the app calls `bok_names`.

**bok_reload** needs no new argument, because the node has the lists. `restart_required` also
becomes true if `zones`, `servers` or `search_domains` of `bok_check` differ from those at the
start, or `names` is null in only one of the two cases, and the node was started with
`bok_start_names`. A change of `dns`, also only of `match_domains`, sets it for every node. Until
the next start, lookups follow the settings of the start as described in section 15.10.

### 15.12 Socket to the app

One packet is one message, integers big endian:

```
offset  size  content
0       1     kind
1       4     number
5       ...   DNS message
```

| Kind | Direction | Content |
|---|---|---|
| 1 | to the app | query, 12 to 1500 bytes. A larger one gets SERVFAIL |
| 2 | to the library | answer with the number of the query, or nothing for "failed" |
| 3 | to the app | there is a new list, number 0, no content. The app calls `bok_names` and stores the text |

The library drops messages of another kind or with less than 5 bytes. The app ignores unknown kinds.
Answers may come in any order. A message of kind 3 that the app does not accept at once is lost, so
the app also calls `bok_names` after the end of the node.

**Descriptor.** As for `tun_fd` in section 12.5, `names_fd` is owned by the library from the call
on:

| Case | Result |
|---|---|
| -1 | no lookups |
| every other number that is no open descriptor, or that of `tun_fd` | `names descriptor: bad file descriptor`, nothing to close |
| no `AF_UNIX` socket of the type `SOCK_SEQPACKET` | `names descriptor: not a socket for packets`, closed |
| refused because of the state, or another error of the start | closed before the return |
| node ends in any way | closed before `bok_stop` and `bok_wait` return |

The order of the checks is: state, tun descriptor, log descriptor, names descriptor, configuration.
The library makes it non-blocking and close-on-exec and closes it exactly once. If the app closes
its end, the node continues, and foreign names get SERVFAIL, also those that wait for an answer.

**What the app has to do**

- create the pair with `Os.socketpair`, keep one end, pass the other with `detachFd()`
- answer queries through the network below and follow a change of this network. Answer every query,
  with nothing after an error or 10 seconds
- *Android 10 and newer:* `DnsResolver.rawQuery`. *Android 8 and 9:* `Network.getAllByName`, which
  knows only A and AAAA. Other types get an answer without content there
- a name without a dot such as `printer`, and names below `.local`: `Network.getAllByName` of the
  network below on all versions, because `rawQuery` does not try its search domains. A and AAAA
  only, as above (not tested yet). The question in the answer must be the one of the query in any
  case
- with a fixed provider for Private DNS: set no DNS server and no search domain, start with -1, and
  say that names do not work
- **open a host from the list only while the node runs with lookups, only if the browser that would
  open it uses the VPN, and always by its complete name in the zone.** The user can
  leave apps out of the VPN. Otherwise show the list without links and say why. `nas.bok` would go
  to a foreign DNS server, and its answer could lead to a forged page
- for a new start, create the new tun device before the old one is closed
- pass `names` from the last start of the same network only, and store it encrypted

### 15.13 Commands, example, messages

**bok invite -settings** copies the section `bok_names` of the node with the same values, but
without `enabled`, because this option has another meaning on a phone. If nothing is left, there is
no section. It stands before `bok`. The section is written from `names.Settings`, because Nebula
reads a name such as `1e3` as a number. `zone` appears if the node has the option, and a fixed name
stands without the zone if one label is left that is a DNS name and not the zone itself.

**bok enroll** and **bok invite** check the template with `bok_check`, so all errors and warnings of
this section appear before the question. In addition they compare the name of the new certificate
with `Collisions`, with the zone of the template and the networks of the new certificate. Known
certificates are those that `bok invite` reads anyway, for `bok enroll` the readable ones among the
same files, and for both those in `/var/lib/bok/names`. Those in `pki.blocklist` of the template do
not count. `Displaced` is asked in the same way. For each result there is a warning before the
question, also with `-cert`. The third one stands for each file that cannot be used, except a
missing one and those in the current directory that do not belong to Nebula:

```
Warning: "NAS" would be reached as nas.bok, like "nas" at 10.20.30.5, fingerprint 1cd91f924a7e.... Phones answer neither of them. If this host got a new address, block the old certificate. If they are two hosts, use another name.
Warning: "guest" takes the address 10.20.30.5 from "nas", fingerprint 1cd91f924a7e.... Phones do not find it as nas.bok any more.
Warning: names could not be compared with /var/lib/bok/names: permission denied. If this node is a lighthouse, run the command as root.
```

The fingerprints are complete. It is a warning and no error, because a host with a new address is a
proper case. Without a collision, output and behaviour stay as they are. All existing errors come
first.

**Example: printer behind a node.** The printer 192.0.2.10 is in a network behind the node `nas`,
10.20.30.5. Three things are needed:

```
# 1. certificate of the node with the network behind it
bok-cert sign -name nas.bok -networks 10.20.30.5/24 -unsafe-networks 192.0.2.0/24

# 2. config.yml of the node, in the section firewall. Without local_cidr a rule covers only the
#    node itself. The node also has to forward packets (net.ipv4.ip_forward), and the printer
#    needs a route back to 10.20.30.0/24 or address translation on the node
  inbound:
    - {port: 631, proto: tcp, group: phones, local_cidr: 192.0.2.10/32}

# 3. phone.yml, then a new reply or invitation for each phone
tun:
  unsafe_routes:
    - {route: 192.0.2.10/32, via: 10.20.30.5}
bok_names:
  hosts:
    printer: 192.0.2.10
```

`bok invite -settings` writes no routes, so that part is added by hand as before.

**Warnings** of program (`-test`, start, reload) and library, as in section 5.7:

| Text | Where | Case |
|---|---|---|
| `bok_names.zone: names in ZONE are never looked up on the Internet` | both | `CheckZone` returns `warn` |
| `bok_names.hosts: NAME has an address outside of the VPN and its routes` | library | an address lies neither in a network of the certificate nor in a route to install. NAME is the complete name, `printer.bok` |
| `bok_names: no lighthouse has an address in the VPN, lookups are off` | library | no servers, no section `dns` |
| `bok_names: dns.nameservers cannot be reached through the VPN, lookups are off` | library | no servers, section `dns` |
| `bok_names: all traffic goes through the VPN, but lookups of other names do not` | library | route `0.0.0.0/0` or `::/0` to install, no section `dns` |

The last four appear only if `enabled` is true. In the library, all of them are part of the result
of `bok_check`. The log contains them if the node was started with `bok_start_names`.

**Log messages**, with `subsystem=bok`. `hosts` is the number of certificates in the list.

| Level | Message | Fields |
|---|---|---|
| info | `Names are handed out` | `hosts`, `file` (empty if not stored). At the start of a lighthouse, and when a reload switches it on |
| info | `List of names changed` | `hosts`, on a phone also `lighthouse` |
| warn | `Two certificates have the same name, it is not answered` | `name`, `fingerprints`, `advice`. On a lighthouse, with all certificates of the name, also expired ones, the newest first. Again if they change. `advice` is the text of the last two lines of `bok-names` |
| warn | `A certificate does not fit into the list of names` | `name`, `fingerprint`. Once per certificate and start |
| warn | `Certificates in the list of names cannot be read` | `count`, `lighthouse` or `file` |
| warn | `The stored names cannot be used` | `error`, on a lighthouse also `file` |
| warn | `The names cannot be stored` | `file`, `error`. Once, again after a success |
| error | `Names are no longer renewed`, `A message about names cannot be handled`, `A lookup has failed` | `error` |
| debug | `No list of names from a lighthouse` | `lighthouse`, `state` |

Names that are looked up are never logged, also not with `debug`.

**Documents and package:** README.md (names on phones, instead of the sentence that they do not
work, the example above, the way out for a host with a new address), ARCHITECTURE.md 7.1 (number of
functions), bok-config(5), bok(1), example configurations, sections 1.1, 6.1, 12.1, 12.6 and 14.3,
the decisions of the owner in ARCHITECTURE.md section 11 (they are listed in 7.5), `patches/`, and
the map of the repository. `debian/changelog` says that an upgraded lighthouse hands out names,
addresses and groups of all nodes to every member of the network, and how to switch it off. README
also says: `-settings` of 1.0.0 leaves out the section without a word, about 64 short fixed names
fit into QR codes together with the usual settings, and a DNS server on the first lighthouse cannot
be reached from phones.

### 15.14 Required tests

Without a network:

- Settings: every row of the tables of errors and types, zones `home.arpa`, `bok.example.com`,
  `internal`, `lab`, with their warnings, `zones` as an unknown option, the zone itself as a fixed
  name, several files, errors in both sections, reload with an invalid section. A template with 64
  names of 10 characters fits into the QR codes.
- Lists and stores: limits, both versions and curves, unknown version, CA, unreadable certificate
  between readable ones, order. The longest stored text can be read again. Fuzz tests for
  `ParseList`, `ParseLists`, `ParseStore`, `Answer`, `Fetch.Reply`, the parser of packets and the
  answers of the app, also with `GOARCH=386`, with lengths such as 0x7fffffff, 0x80000000 and
  0xffffffff. No input causes a panic or more than 4 MiB of memory.
- Clock and CA of a lighthouse: 200 hours behind, 10 years ahead, CA missing, certificate blocked by
  mistake, each with a restart. After the correction the list is the same as before.
- A node that goes back to its earlier certificate after the later one was blocked or its CA
  removed. Certificates of a removed CA that fill the store. A node that uses two certificates in
  turns with a full store: the store comes to rest.
- Names: every row of the tables in section 15.5, with the lists in all orders. `google.com`,
  `google.com.bok`, `wpad`, `NAS` and `nas`. Certificate of a foreign CA, CA removed by a reload.
  A certificate that begins in 2 minutes. Search domains equal to, above and below the zone. A fixed
  name in place of a certificate, and the entry of this certificate in `Hosts`. All of it also with
  the zone `bok.example.com`.
- Exchange: an implementation of the independent suite as lighthouse against the library, and as
  phone against the program. Lists with 0, 1 and `MaxList` bytes, change during the transfer once
  and four times, lost, repeated and late replies, wrong hash, hash of zeros, part that is one byte
  too short or too long, reply from another node, requests of 49 and 50 bytes. No reply is longer
  than its request.
- Queries: every row of the tables in section 15.10, IPv4 and IPv6, with and without OPT, upper and
  lower case, all types for reverse names above, below and at an address of the VPN. Every own
  answer has at most 512 bytes.

In isolated networks, with real programs:

- A lighthouse without inbound rules, and one with `tun.disabled`, gives the list to a phone. Its
  firewall still drops packets to port 53. The same message through a relay between ordinary nodes,
  with the test hook of the suite.
- Restart of the lighthouse while a node is switched off: its name is still in the list. File
  missing, damaged, not writable, disk full for a while. The node runs in all cases. The unit works
  with the options of the package.
- Lighthouse 1.0.0, phone 1.1.0 and the reverse, one lighthouse of each version, settings with
  `bok_names` for program and library 1.0.0.
- Phone with a real tun device: `getaddrinfo` for known, unknown and foreign names, and for names
  without a dot with the zone as search domain, reverse lookup, 8192 bytes with MTU 1300, both IP
  versions, port 853 and TCP 53. The capture on the lighthouse contains no query.
- No name in the zone and no reverse name of the VPN appears on the socket to the app, also without
  a list, with silent lighthouses, and with names such as `x.BOK.`. `nas` with a certificate `nas`
  or `nas.bok`, and `desk.lab` with a certificate of this name, appear there at once, without a
  wait.
- Rounds: random sequences of events, no network at the start and no lookup, all combinations of old
  and new lighthouses with `bok_rebind` and a reload, 30% loss in each direction, a network that
  ends with the first tunnel, sleep in the middle of an attempt, a new lighthouse in a reload,
  `bok_rebind` in the pause.
- Times: with one silent lighthouse that is old, an unknown name after the second round gets its
  answer within 0.5 seconds. With one that has answered before, `x.bok` and its repetitions take at
  most 2.5 seconds together, and `x` reaches the app without a wait. A new host is known at the
  latest 45 seconds after its tunnel to the lighthouse, if the round before brought at most 16 KiB.
  After a new list, this is up to 75 seconds with 100 nodes, about 165 with 350 and 285 with 700.
  `MaxList` with a delay of 250 ms arrives.
- Without a lighthouse: stored list at the start, SERVFAIL without a list, NXDOMAIN with one.
- `names_fd` -1: no packet is answered, the list arrives, `bok_names` shows it. A start in which no
  query ever arrives.
- `bok_names`: every row of the table of calls. `zones` has exactly one entry in every result.
- A reload that changes `enabled` in both directions, the zone, `dns.nameservers`, `match_domains`
  and the search domains, and one that adds or removes the section `dns`: lookups follow the
  settings of the start, own names of the start never reach the app or a server, `restart_required`
  is true. A node that was started with `enabled: false`.
- The section `dns` with `match_domains` missing, empty and set.
- Forged UDP packets from port 53 of the lighthouse, with a firewall that allows everything, do not
  reach the phone.
- An intended panic in the fetching: known and foreign names still work. One in the handling of a
  query: the next query works.
- `bok invite` and `bok enroll`: `NAS`, `nas.bok` and `nas` against a known `nas`, with the same and
  another address, expired 29 and 31 days ago, and on the block list of the template. Another name
  with the address of `nas`. A list of the lighthouse that cannot be read. Without a collision,
  output and exit code are those of 1.0.0.
- Descriptors: each row of section 15.12 with the recorder of system calls, closed exactly once, 15
  starts and stops, stop during a round, during a waiting query and with a full socket. Limits of
  the suite for time, threads and memory.
- No system call of the library while nothing is looked up, except those of Nebula and Bok without
  names.
- 10000 queries in one second, foreign and unknown: bounded memory, and a known name is still
  answered. Each foreign query gets an answer.
- Foreign answers with TTL 0, 60, 61, 604800 and 2^32-1 in all three sections, with and without an
  OPT record: at most 60 arrives, the OPT record and all other bytes of the records are unchanged.
  Unreadable records lead to SERVFAIL.
- 256 foreign queries that the app never answers: query 257 still reaches the app, and only the
  first one gets SERVFAIL.
- `hosts` of `bok_check` with and without fixed names, equal to those of `bok_names`. A reload that
  changes only a fixed name does not set `restart_required`.
- `node` of `bok_names`, with arguments and with NULL, also after a reload with a renewed
  certificate. It equals `certificate.fingerprint` of `bok_check` and the output of `bok-cert print
  -json`.
- Throughput of a lighthouse with the patch, and of the library with the wrapped device: at most 2%
  below 1.0.0. Results in section 15.15.
- `make test-nebula` with the new patch.

On Android, by the app: 8192 bytes in one packet (done on Android 15 with 8094), ICMP code 13 for
port 853, all modes of Private DNS, change of the network below, Android 8 and 9, battery.

### 15.15 Experiments

| Question | Result |
|---|---|
| Does the message get past the firewall? | Yes. Lighthouse without inbound rules: UDP to port 53 dropped, the list of 65 certificates (11104 bytes) complete after 11 requests |
| Does the phone recognise invented entries? | Yes. A certificate of a foreign CA and an expired one were refused, 63 accepted |
| Through a relay | Yes, between ordinary nodes: 10250 bytes in 10 requests, no direct address, relay in use. 2 of 2 runs |
| Lighthouse whose direct way is closed, with a relay available | No answer and no tunnel. Nebula never asks lighthouses about lighthouses, and a lighthouse announces no relays |
| Load with the race detector: 6 nodes with 4 senders each, pings, changes of the list, closed tunnels, 45 seconds, 3 runs at the same time | 886000 messages and about 820000 correct replies in each run, no wrong one. A stop under load took 1 ms |
| Reports of the race detector there | One kind: `cachePacket` and `continueHandshake` in Nebula, when a packet is stored during a handshake. Ordinary packets cause it too, also in the control run without the hook. The worst effect visible in the code is a message that is lost, and it is repeated |
| Program 1.0.0 as lighthouse | Starts with a section `bok_names`. Logs `Unexpected packet received` (debug) for each request, sends nothing, the tunnel stays the same |
| Nebula's tests with the patch | All packages and the end-to-end tests pass. With entries in the tables of `header` they fail |
| UDP answer of 8192 bytes, one packet, tun device with MTU 1300 | Arrives on Linux 7.3, IPv4 and IPv6, and with 8094 bytes in the resolver of Android 15 |
| Resolver of Android (source, branch main) | Buffer of 8192 bytes, OPT record only with encrypted DNS. A name with a dot is asked as it is first, then with each search domain, also after an error of the server. SERVFAIL is asked again |
| Rules of section 15.5 | A model of steps 1 to 4 gives the results in the table of cases. In 100000 random sets the order of the certificates had no effect, and no certificate got a name with a dot outside of the zone |
| Time until the first list, 100 starts of the library with a real lighthouse | The tunnel is up after 0.3 to 1.2 s, median 0.7 to 1.0 s, because replies of the first second after the start are refused (section 3.6). The list follows at most 10 ms later, since Nebula has kept the request |
| Cost of the wrapped device for each packet, benchmark on amd64 | Other addresses: 3 ns from the phone and 2.5 ns to it. The DNS server, without the section `dns` the first lighthouse: about 30 ns for a packet to it and 25 ns for one from it, because its header has to be read. No allocation |
| Throughput of a lighthouse compared with 1.0.0 | +10.1, +0.3 and +1.8% in 3 runs, standard error 2 to 7. As fast as 1.0.0 |
| Throughput of the library with lookups, full configuration, compared with `bok_start` of 1.0.0, amd64 | -3.5, -3.4 and -2.5% (7 pairs each, standard error 1.8 to 2.4), -1.1% (14 pairs, 1.4), -1.5% (45 pairs, 1.0). Together roughly 1 to 3% slower, at about 2700 Mbit/s. The limit of 2% in section 15.14 is neither confirmed nor clearly missed |
| Which part makes it slower | Not found. The present library with `bok_start` -0.6%, names without lookups +0.6%, both with a standard error above 1. Possible cause: the measured traffic went to the first lighthouse, so each packet took the longer way of the first row. 30 of about 3800 ns are close to 1%. This is calculated, not measured, and would not concern traffic with other nodes |
| Data of a first list, certificates of 177 bytes | 100 nodes: 17.7 KB, pause 1 minute. 350 nodes: 62 KB, mostly 2.5 minutes. 700 nodes: 124 KB, mostly 4.5 minutes. The random lengths of the requests change the number of replies and their headers. Longer certificates, for example with groups, make it more |
| Time from the start of a lighthouse until the phone has its list, lookups every 0.2 s or more, 15 delays from 0.5 to 25 s after the start of the phone, each 3 times with and without pings to the lighthouse | At most 1.8 s with a delay up to 4.5 s, at most 3.0 s up to 9 s, at most 4.0 s after that. With 30 s between all rounds it took 21 s with a delay of 10 s |
| The same without lookups | Delay of 3, 5.5, 10, 25 and 60 s: 1, 3, 2, 13 and 98 s, by the times of the rounds without a cause |
| Sizes of all datagrams in the first 3 s, 40 starts each, `padding_max` 512, with decoys | A phone that does not fetch: 65 to 834 bytes. With an unchanged list: 67 to 900, the same distribution (quartiles 302, 429 and 572 against 301, 420 and 573). Without a list: 9 of 40 starts with a datagram of 1184 bytes or more. With a new list of 60 nodes: all starts, 15% of the datagrams. With requests of 1100 bytes it was every start in all three cases, with 60 nodes 60% of the datagrams |
| Time for a list, from the tunnel to the table, median of 10, before and after the lengths became random | 60 nodes: 5 ms in both cases, with a round trip of 50 ms 0.57 and 0.72 s. 700 nodes: 44 and 45 ms, with 50 ms 6.1 and 8.0 s, with 250 ms 29.5 and 38.5 s (calculated time) |
| The same, longest cases | 2 of 10 transfers of 700 nodes took 16 s: after at most 10 s the lighthouse adds the certificate of the new phone to its list, and the transfer begins again. This happens once for each new phone |
| Phones without lookups on a network that loses 30% of the datagrams in each direction, 25 nodes, 100 phones | Without a list after 170 s: 5, after 800 s: 2, which go on asking. Before the search went on after a transfer that broke off, and after a lighthouse seemed to be old, it was 18 after 170 s, for good |
| The network ends when the first tunnel is up, and returns after 4 to 35 s together with `bok_rebind`, no lookups | The list comes 0.7 to 3.6 s later. Before, it never came if the network returned after 4 to 25 s |

Not tested: storage under systemd.

### 15.16 Order of the implementation

Two steps, each with its tests and complete in itself. Only the version after the second one is
released. Both are implemented.

**Step 1: settings, lighthouse, list of hosts**

- `names` without `Fetch`, the section `bok_names`, its warnings
- the patch, `bok.service`, the service of a lighthouse, `bok ctl bok-names`
- `bok invite -settings`, the warning of `Collisions` in `bok invite` and `bok enroll`
- `bok_check` with `names` (complete, also `servers` and `search_domains`) and
  `certificate.fingerprint`
- `bok_names` with arguments. After this step alone, the form with NULL always returned `no_names`

The tests ask the lighthouse with the implementation of the independent suite, which also makes
texts in the form of section 15.4 for `bok_names`. The app can build storage and list of hosts with
this step.

**Step 2: fetching and lookups**

- `Fetch`, the rounds, `resolver`
- `bok_start_names`, `bok_names` with NULL, `names` in `bok_status`, `restart_required`
- `"names": 1` in `bok_version`, which says that all of it is there

## 16. Groups and large certificates

Since version 1.2.0. The reasons are in A 7.6. Two functions: programs show the groups of a
certificate, and warn about a certificate that is too large for some networks. No format on the wire
and none of the files change, and nothing that works with 1.1.0 is refused.

### 16.1 Groups for display

The groups of a certificate come from whoever has signed it, and those of other nodes through a
lighthouse. For display, `node.DisplayGroups` turns them into a list that is safe to show:

```go
// DisplayGroups returns the groups of a certificate for display. cut is false only if shown contains
// exactly the texts of the certificate. nil becomes an empty list.
func DisplayGroups(groups []string) (shown []string, cut bool)
```

1. Only the first 256 groups count, in the order of the certificate. Equal ones stay.
2. Each one passes `Clean` (section 4.4), which hides secrets, and then `DisplayName` (section
   13.6). So control characters, line breaks, tabs, invisible characters, invalid UTF-8, a space at
   the beginning or end and a combining mark at the beginning become U+FFFD, and the text ends after
   64 characters (code points). Nothing is appended to a text that was cut. The rule for the end
   applies after the cut: if character 64 of a longer group is a space, U+FFFD takes its place. Only
   characters are counted here, so 64 characters of 4 bytes stay. The limit of 253 bytes for names
   (section 13.6) does not apply.
3. `cut` is true if a group was left out, or if one of the shown texts differs from the one in the
   certificate, whatever the reason: shortened, a character replaced, a secret hidden.

| In the certificate | Shown | `cut` |
|---|---|---|
| no groups | `[]` | false |
| an empty group. `bok-cert` does not sign it, but other programs can. Only version 1: Nebula cannot read a certificate of version 2 with one | an empty text | false |
| `phones`, `family` | `phones`, `family` | false |
| 64 times `ä` | the same | false |
| 65 times `ä` | 64 times `ä` | true |
| `a`, line break, `b` | `a`, U+FFFD, `b` | true |
| `x` and a space | `x`, U+FFFD | true |
| a network key in the form `bok1:...` | `bok1:(hidden)` | true |
| U+FFFD itself | the same | false |
| 256 groups | all | false |
| 257 groups | the first 256 | true |

- **One field for all reasons,** because an app needs only one sentence for it: what you see is not
  exactly what is in the certificate. A replaced character counts, since two different groups can
  look the same after it, as after a cut.
- **256 and not 100,** because the number that a network can use depends on the length of the names.
  With the shortest possible different names, 232 groups fit into packets of 1232 bytes (section
  16.9). So no different groups are ever left out in a network without the warning of section 16.5.
- **The size of the result has no limit of its own.** The list of one lighthouse has at most 128 KiB
  of certificates. A character of a group becomes at most 6 bytes of JSON, for example `<`, so all
  groups of a full list have at most about 713 KiB (calculated), with ordinary names about as much
  as the certificates. A phone asks up to 16 lighthouses and shows each certificate once. If all of
  them hand out full lists without a common certificate, `bok_names` returns the groups of 2 MiB of
  certificates, in the worst case about 11 MiB (calculated). This needs about 500 certificates of 4 KB
  that the own CA has signed, so nobody can cause it from outside, and an additional limit is not
  worth the effort.
- **For display only.** Firewall, signing and comparisons use the certificate itself. The result of
  this function must not get there.

### 16.2 Fields

Both fields are new and always present. `BOK_INTERFACE` stays 1. `bok_version` gets no field,
because callers see from the presence of `groups` whether the library knows it. If it is missing,
the groups are not known.

**bok_check:** `groups` and `groups_cut` in `certificate`, behind `fingerprint`. They belong to the
certificate that the object describes, so with certificates of both versions to that of version 2.

```json
"certificate": {"name": "phone", "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z", "fingerprint": "77aa...", "groups": ["phones"], "groups_cut": false}
```

`groups` is `[]` for a certificate without groups, never null.

**bok_names:** `groups` and `groups_cut` in each entry of `hosts`, behind `fingerprint`.

| Entry | `groups` | `groups_cut` |
|---|---|---|
| fixed name, without a certificate | null | null |
| certificate without groups | `[]` | false |
| every other one, also with a `problem` | the list | true or false |

An entry always describes exactly one certificate, that of its `fingerprint`, and shows the groups
of this one. If a host has several certificates, section 15.5 decides which of them have an entry.
Groups of several certificates are never put together, because a node never has the rights of two
certificates at the same time.

`bok ctl bok-names -json` has the same entries and so gets both fields. Its text form stays as it
is: it is made to find problems with names, and groups would make the lines too long.

**Before joining.** The app has to call `bok_check` with the opened reply or invitation before it
stores it (sections 13.9 and 14.5). This shows the groups that the device gets, so `bok_enroll_open`
and `bok_invite_open` need no field of their own.

### 16.3 A phone without groups

`bok invite` and `bok enroll` print a line `Groups:    none`, which is easy to overlook. In addition
there is a warning if both are true:

1. The new certificate has no groups, with `-cert` the existing one.
2. At least one certificate in the directory `phones` has groups and is valid now for a CA of
   `-ca-crt`, by `VerifyCertificate` with the current time and with `pki.blocklist` of the template.
   Certificates of CAs do not count. One with the same name does, since an empty `-groups` in a
   renewal takes the groups away.

```
Warning: no groups, although certificates in phones have some: "family", "phones". Firewall rules for groups do not let this phone in. Use -groups to set them.
```

- With `-cert`, the last sentence is `Sign a new certificate with -groups to set them.`
- The groups are those of all certificates from point 2 after `DisplayGroups`. Equal texts then
  appear once, also if the groups behind them differ. They are sorted by the bytes of these texts,
  then put in quotes by `strconv.QuoteToASCII` and separated by a comma and a space. There are at
  most five. If there are more, ` and N more` follows, for example `"a", "b", "c", "d", "e" and 3
  more`.
- The line `Groups:` stays.
- **Order of all warnings,** which is that of 1.1.0 with two additions, marked as new:

  1. those of the check of the template, in the order of `bok_check`: sections of the library
     (12.7), those of section 5.7, *new:* the size of the certificate (16.5), then those about names
     (15.13)
  2. only `bok enroll`: files with certificates that cannot be used
  3. the list of a lighthouse that cannot be compared, then equal names, then addresses of other
     hosts (15.13)
  4. *new:* no groups
  5. only `bok invite`: unsafe networks of the earlier certificate, then lighthouses with only
     private addresses (14.3)

  In `bok enroll`, the instructions for the code follow, and then the question.
- Without the directory `phones` there is no warning. Nodes in the current directory do not count,
  because groups for computers say nothing about phones.
- Files that cannot be used are treated as before: an error in `bok invite`, a warning in `bok
  enroll`.

### 16.4 Size of the first packets

A connection begins with two messages, and each contains the whole certificate of its sender. The
second one is always the longer one, and it is longest on the way through a relay. S is the length
of this datagram:

```
H = length of the certificate as it is sent, without its public key (MarshalForHandshakes)
K = length of a public key: 32 with Curve25519, 65 with P256
v(x) = bytes of the number x as a varint of Protocol Buffers: 1 below 128, 2 below 16384, 3 below 2097152

D1 = 1 + v(H) + H + 6 + 10 + 2           content of message 1: certificate, index, time, version
D2 = D1 + 6                              message 2 has a second index
P  = 1 + v(D) + D
M1 = 16 + 2 K + P1                       header, two public keys, content
M2 = 16 + 2 K + 16 + P2 + 16             two tags more
direct = M + 52                          the envelope, section 2.4
relayed = M + 32 + 52                    header and tag of the relay
S = M2 + 84
```

For H from 128 to 16356 this is `S = H + 226` with Curve25519 and `S = H + 292` with P256. Padding
does not count, because it never makes a datagram longer than `max_datagram` (section 2.6).

H depends on the version. Version 1: the length of the message in Protocol Buffers without the field
`publicKey`. Version 2: the length of the sequence without the elements for curve and public key. In
both cases the lengths of the parts around it are those of the shorter content.

**S is the upper limit.** An index is a random number and usually has 5 bytes, so a packet can be 1
byte shorter for each index, rarely more. If S is just above a limit, a connection can therefore
succeed sometimes.

**Why this packet.** Every node can be reached through a relay, and nobody knows beforehand who
begins. The size does not depend on the certificate of the other end.

**Limits.** They apply to the length of a packet that is really sent. On the direct way it is at
most S - 32, through a relay at most S. The warning always uses S.

| Packet sent | What happens |
|---|---|
| up to 1232 | fits through every line on which IPv6 works, as all packets of Bok with the default `max_datagram` |
| above 1232 | some lines do not take it in one piece |
| above 1452 | IPv6 divides it into fragments on an ordinary line of 1500 bytes, IPv4 above 1472. If fragments are dropped, the two nodes do not connect |
| above 9001 | does not fit into the buffer of a receiver with default settings, so the two nodes do not connect. It never fits into the buffer of a relay, but with UDP offloads into that of a receiver |

A certificate of more than 4096 bytes is also missing in the list of names (section 15.3), with an
entry in the log of the lighthouse. That is far above the first two limits, so the warning does not
mention it.

The limits are constants. A higher `max_datagram` does not move the first one, because it says what
an administrator expects of his own lines, not of those that a phone uses.

### 16.5 The warning

One of three texts, in one line. NAME is the name by `strconv.QuoteToASCII`, G the number of groups,
N that of networks and unsafe networks together. There is no form for the singular.

```
the certificate "NAME" is large (groups: G, networks: N). The first packets of a connection have up to S bytes. Some lines take only 1232, and there this node may not connect. Use fewer or shorter groups, or fewer networks.
the certificate "NAME" is large (groups: G, networks: N). The first packets of a connection have up to S bytes. Above 1452 they can be sent in pieces, and where these are dropped, this node never connects. Use fewer or shorter groups, or fewer networks.
the certificate "NAME" is large (groups: G, networks: N). The first packets of a connection have up to S bytes. Nodes with default settings receive at most 9001, so this node may not connect to any of them. Use fewer or shorter groups, or fewer networks.
```

The first one stands for S from 1233 to 1452, the second from 1453 to 9001, the third above. It says
"may not", because up to 9033 the direct way still works. It is only a warning everywhere: the node
starts, the certificate is signed, and exit codes stay.

| Place | Form |
|---|---|
| `bok`, at the start, with `-test` and after each successful reload | warning in the log, with those of section 5.7 and behind them |
| `bok_check` | in `warnings`, in the same place |
| `bok_start`, `bok_start_names`, `bok_reload` | in the log of the library |
| `bok enroll`, `bok invite` | `Warning: TEXT` before the question, because the check of the template uses a certificate with the same content (section 13.7) |
| `bok-cert sign` | `Warning: TEXT` on stderr, section 16.6 |

**The own certificate of a node** is `pki.cert` of the settings that apply from now on, in a reload
the new ones. It is a PEM text if it contains `-----BEGIN`, otherwise a file, as in Nebula.

- If there are several certificates, there is one warning, for the one with the greatest S. On
  equality it is the first.
- The file is read once more, before Nebula does it. **Only a regular file is opened,** and at most
  the first 1 MiB read. A certificate behind it is not looked at. `Stat` decides it before, and
  follows links. Opening a pipe such as `/dev/fd/63` and closing it again would already end the
  program that writes to it, and the node would no longer start. Then there is no warning.
- Opening does not wait, and `Stat` looks at the opened file again, because a pipe can have taken its
  place in between. Reading does not move the position of the file, because on some systems
  `/dev/stdin` shares it with the later reading by Nebula.
- The warning stands in front of those about names (15.13), in the log of the program as in
  `bok_check`.
- A block that cannot be read as a certificate is skipped, also one of an unknown version or curve,
  and the next one counts, as in Nebula. All other errors lead to no warning, since Nebula reports
  them itself.
- In a reload, the warning is about the new certificate, also if Nebula refuses it afterwards and
  keeps the previous one. As all warnings of section 5.7, it is missing if the section `bok` cannot
  be used.
- `MarshalForHandshakes` changes a certificate of version 1 for a moment. So the function works on a
  certificate of its own that was read for this purpose, never on one that Nebula uses.

### 16.6 bok-cert sign

`bok-cert` is Nebula's `nebula-cert`. The patch gets two new files and four lines in an existing
one. Section 6.1 contains them as part of the whole patch.

`handshake/bok.go`, used by program, library and `bok-cert`, so that there is one calculation and
one text:

```go
package handshake

import (
	"fmt"
	"math"
	"strconv"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/header"
)

const (
	tagLen  = 16
	sealLen = 52 // the envelope of Bok

	everywhereLen = 1232 // fits through every line on which IPv6 works
	piecesLen     = 1452 // an ordinary line of 1500 bytes without the headers of IPv6 and UDP
	receiveLen    = 9001 // udp.MTU
)

// DatagramLen returns the length of the longest datagram that contains the certificate: the second
// message of a handshake, on its way through a relay. Nobody else may use the certificate meanwhile.
func DatagramLen(c cert.Certificate) (int, error) {
	b, err := c.MarshalForHandshakes()
	if err != nil {
		return 0, err
	}
	payload := MarshalPayload(nil, Payload{
		Cert:           b,
		InitiatorIndex: math.MaxUint32,
		ResponderIndex: math.MaxUint32,
		Time:           math.MaxInt64,
		CertVersion:    uint32(c.Version()),
	})
	message := header.Len + 2*len(c.PublicKey()) + tagLen + len(payload) + tagLen
	return header.Len + message + tagLen + sealLen, nil
}

// SizeWarning returns a warning if the certificate makes the first packets of a connection too long
// for some networks, otherwise "".
func SizeWarning(c cert.Certificate) string {
	n, err := DatagramLen(c)
	if err != nil || n <= everywhereLen {
		return ""
	}
	effect := fmt.Sprintf("Some lines take only %d, and there this node may not connect.", everywhereLen)
	if n > piecesLen {
		effect = fmt.Sprintf("Above %d they can be sent in pieces, and where these are dropped, this node never connects.", piecesLen)
	}
	if n > receiveLen {
		effect = fmt.Sprintf("Nodes with default settings receive at most %d, so this node may not connect to any of them.", receiveLen)
	}
	return fmt.Sprintf("the certificate %s is large (groups: %d, networks: %d). The first packets of a connection have up to %d bytes. %s "+
		"Use fewer or shorter groups, or fewer networks.",
		strconv.QuoteToASCII(c.Name()), len(c.Groups()), len(c.Networks())+len(c.UnsafeNetworks()), n, effect)
}
```

`cmd/nebula-cert/bok.go`:

```go
package main

import (
	"bytes"
	"fmt"
	"io"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/handshake"
)

// checkSize warns about a new certificate that is too large for some networks. It returns an error
// for one that no node can read, so that it is not written.
func checkSize(crts []cert.Certificate, errOut io.Writer) error {
	for _, c := range crts {
		b, err := c.MarshalPEM()
		if err != nil {
			return fmt.Errorf("error while marshalling certificate: %s", err)
		}
		// The scanner of a node accepts less than the parser.
		scanner := cert.NewPEMScanner(bytes.NewReader(b))
		scanner.Scan()
		if err = scanner.Err(); err == nil {
			_, _, err = cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		}
		if err != nil {
			return fmt.Errorf("refusing to write a certificate that nobody can read, probably because it is too large: %s", err)
		}
		if warning := handshake.SizeWarning(c); warning != "" {
			fmt.Fprintln(errOut, "Warning:", warning)
		}
	}
	return nil
}
```

`cmd/nebula-cert/sign.go`, behind the signature and before the first file is written:

```diff
@@ -383,6 +383,10 @@
 		return fmt.Errorf("invalid version: %d", version)
 	}
 
+	if err := checkSize(crts, errOut); err != nil {
+		return err
+	}
+
 	if !isP11 && *sf.inPubPath == "" {
```

- The content of the message comes from `MarshalPayload`, so the calculation follows Nebula if a
  later version adds a field. The number of keys and tags follows from the Noise pattern IX.
- A unit test of Bok makes both messages with `handshake.Machine` and compares `DatagramLen` with
  the longer one plus the relay and `codec.Overhead`. Another one checks the third text at `udp.MTU`
  and one byte more. So changes of Nebula are noticed when it is upgraded.
- With `-out-crt -`, stdout contains only the certificate, as before.
- `ca`, `print` and `verify` do not warn. The certificate of a CA is not part of a handshake.

**Refused: a certificate that no node can load.** Nebula signs certificates of any size with exit
code 0. But a node reads its file with `cert.NewPEMScanner`, which accepts blocks of at most 131072
bytes of PEM text, and the parser refuses certificates of version 2 with more than 65536 bytes. The
command reads each certificate back in the same way. If this fails, it ends with exit code 1 and
writes neither certificate nor key:

```
Error: refusing to write a certificate that nobody can read, probably because it is too large: bad wire format
```

The end of the line is the error of Nebula, `bad wire format` with version 2 and
`bufio.Scanner: token too long` with version 1. The condition is that it cannot be read back, not a
number. So certificates of version 1 with more than 64 KiB, but at most 131072 bytes of PEM text, are
written, with the warning.

### 16.7 Packages and documents

| Place | Change |
|---|---|
| `patches/` | section 16.6. Sections 6.1, A 7: two new files, one more changed one |
| `go.mod` | `github.com/flynn/noise` is a direct requirement, only for the test of `DatagramLen` |
| `internal/node` | `DisplayGroups`, imports `enroll` in addition. `NameEntry` gets the fields. `Warnings` calls `handshake.SizeWarning` for the own certificate |
| `internal/names` | `Entry` gets `Groups []string`, unchanged from the certificate |
| `internal/libbok` | the fields in `bok_check` |
| `cmd/bok` | the warning of section 16.3 |
| `README.md` | about how many groups are possible, and what the warning means |
| bok(1) | both warnings, the fields of `bok-names -json` |
| bok-cert(1) | it is no longer only `nebula-cert` under another name: the warning on stderr, and the refusal with exit code 1 and without files |
| `debian/changelog` | version 1.2.0 |

`bok.h` gets only a sentence about unknown fields.

### 16.8 Required tests

Without a network:

- `groups` and `groups_cut` of `bok_check` for each row of the table in section 16.1, and with
  certificates of both versions with different groups.
- `bok_names` with arguments and with NULL: a fixed name, a certificate without groups, with groups,
  an expired one, an ambiguous one, and a renewal with other groups, which shows only the new ones.
  The same entries in `bok ctl bok-names -json`. The text form is that of 1.1.0.
- One full list in which each certificate has as many groups of 64 times `<` as possible: the result
  of `bok_names` is complete JSON, and the JSON text of `hosts` has less than 1 MiB. Two such lists
  with different certificates: the entries of both are complete. There is no limit for several
  lists.
- Groups with secrets, escape sequences and texts from right to left: none of them appears unchanged
  in a result or on a terminal, and a firewall rule with the exact original group still works.
- S for each row of the first table in section 16.9, with certificates made by `bok-cert sign`. The
  calculation of the tests is written from section 16.4.
- The three texts with S of 1232, 1233, 1452, 1453, 9001 and 9002 bytes, with Curve25519, in
  `bok-cert sign`, `bok -test`, the log of a node after start and reload, `bok_check`, `bok invite`
  and `bok enroll`, also with `-cert`. Exit codes and files are those of 1.1.0. A group of suitable
  length sets the last bytes.
- The same with one group of 900 characters, and with one group and 60 networks, 1 of IPv4 and 59 of
  IPv6. With IPv4 only, 60 networks are too short for a warning.
- `bok-cert sign` above 65536 bytes: version 2 ends with 1 and writes no file, version 1 writes
  both. Also with `-out-crt -`, and with `-in-pub`. Version 1 with 131072 bytes of PEM text is
  written, and `bok -test` loads it. With more, the command ends with 1 and writes no file.
- `pki.cert` as a file, as PEM text, with certificates of both versions, missing, damaged, and as a
  named pipe: the node behaves as with 1.1.0, and with the pipe it starts.
- A reload with a larger certificate warns, one with a smaller one no longer does.
- A phone without groups: every condition of section 16.3 alone, with the certificates in `phones`
  expired, not valid yet, blocked, of another CA, without groups. Five and six different groups,
  some with letters outside ASCII. A renewal with an empty `-groups`. `-cert`. Without `phones`.
- The order of section 16.3 with as many warnings as possible at once, for both commands.
- Without groups in the network and with small certificates, the output of `bok invite`, `bok
  enroll`, `bok-cert sign` and `bok -test` is that of 1.1.0, except for times, fingerprints, codes
  and the version.

In isolated networks:

- The lengths of both messages in the capture are those of section 16.4, for both curves, both
  versions, direct and relayed. A packet may be up to 4 bytes shorter for each index, usually 0 or
  1, and never longer.
- The limits, with Curve25519 and the same content at both ends. The table shows the length of
  message 2 as it is sent, and in brackets the H for it. A test demands "does not connect" only 3
  bytes above the limit, because an index can make a packet shorter.

  | Case | Connects: direct | relayed | Does not connect: direct | relayed |
  |---|---|---|---|---|
  | IPv4, fragments are dropped | 1472 (H 1278) | 1472 (H 1246) | 1475 (H 1281) | 1475 (H 1249) |
  | IPv6, fragments are dropped | 1452 (H 1258) | 1452 (H 1226) | 1455 (H 1261) | 1455 (H 1229) |
  | default settings | 9001 (H 8807) | 9001 (H 8775) | 9004 (H 8810) | 9004 (H 8778) |

- Nodes with 1.0.0 and 1.1.0 and a certificate with 70 groups connect with 1.2.0 in both directions.
- `make test-nebula` with the new patch.

### 16.9 Experiments

Real nodes of version 1.1.0 in isolated networks, 100 runs. The packets were opened with the network
key, so the padding is not part of the lengths.

**Calculated and measured.** Both ends have certificates with the same content. The table shows the
longest datagram, calculated / measured. "60 groups" have 10 characters each, "long" are 4 groups
with 200 characters. The names are `nodeA.bok` and `nodeB.bok`, and each certificate has one network of
IPv4 with a prefix of 24 bits, such as 10.20.30.1/24. "networks" are 5 groups of 10 characters and in
addition, with version 2, 20 networks such as 2001:db8::1/64 to 2001:db8:13::1/64 and the unsafe ones
192.0.2.0/24 and 198.51.100.0/24, with version 1 these two and 203.0.113.0/24 as unsafe ones.

| Curve | Version | Content | H | Message 1, direct | Message 2, direct | Message 2, relayed = S |
|---|---|---|---|---|---|---|
| 25519 | 1 | no groups | 136 | 292 / 292 | 330 / 330 | 362 / 361 |
| 25519 | 1 | 60 groups | 857 | 1013 / 1013 | 1051 / 1051 | 1083 / 1083 |
| 25519 | 1 | 95 groups | 1277 | 1433 / 1433 | 1471 / 1471 | 1503 / 1503 |
| 25519 | 1 | 650 groups | 7937 | 8093 / 8093 | 8131 / 8130 | 8163 / 8163 |
| 25519 | 1 | long | 949 | 1105 / 1105 | 1143 / 1143 | 1175 / 1175 |
| 25519 | 1 | networks | 229 | 385 / 385 | 423 / 423 | 455 / 455 |
| 25519 | 2 | no groups | 137 | 293 / 293 | 331 / 331 | 363 / 363 |
| 25519 | 2 | 60 groups | 864 | 1020 / 1020 | 1058 / 1058 | 1090 / 1090 |
| 25519 | 2 | 95 groups | 1284 | 1440 / 1440 | 1478 / 1478 | 1510 / 1510 |
| 25519 | 2 | 650 groups | 7944 | 8100 / 8100 | 8138 / 8138 | 8170 / 8170 |
| 25519 | 2 | long | 956 | 1112 / 1112 | 1150 / 1149 | 1182 / 1182 |
| 25519 | 2 | networks | 600 | 756 / 756 | 794 / 793 | 826 / 826 |
| P256 | 1 | 60 groups | 867 | 1089 / 1089 | 1126 / 1126 | 1159 / 1159 |
| P256 | 1 | 95 groups | 1286 | 1509 / 1508 | 1547 / 1546 | 1578 / 1578 |
| P256 | 2 | 60 groups | 870 | 1093 / 1092 | 1131 / 1131 | 1163 / 1162 |
| P256 | 2 | 95 groups | 1290 | 1513 / 1513 | 1551 / 1551 | 1583 / 1582 |
| P256 | 2 | 650 groups | 7950 | 8173 / 8173 | 8211 / 8211 | 8242 / 8242 |

A signature with P256 usually has 70 to 72 bytes and is another one each time, so H differs by up to
2 between the two ends and between runs. In all runs together there were 400 pairs of values: 376
equal, 24 with 1 byte less than calculated, none with more.

**Limits.** The numbers are the calculated length of message 2 as it is sent, so on the direct way
they are S - 32. One run for each number, except for 9002.

| Question | Result |
|---|---|
| Fragments dropped, IPv4 | 1472 bytes connect, 1473 do not, direct and relayed |
| Fragments dropped, IPv6 | 1452 bytes connect, 1453 do not, direct and relayed |
| Receive buffer | 9001 bytes connect, 9003 do not, direct and relayed. With 9002, 2 of 9 direct runs connected. In the one whose packets were listed, the packet had one byte less, because of an index |
| `listen.udp_offloads` and `tun.use_offloads` at all nodes | direct, 9100 and 12000 bytes connect. Relayed they never do |
| Certificate of version 2 with 66173 bytes | is signed with exit code 0, and cannot be read: `bad wire format`. One of version 1 with 96164 bytes can be read |
| Tests of Nebula for `handshake` and for `sign` with the additions of section 16.6 | pass |

**How many groups.** The greatest number whose S is not above the limit, calculated with
certificates made by `bok-cert`, for the name `computer.bok` and one network of IPv4:

| Groups | 25519: 1232 | 1452 | 9001 | P256: 1232 | 1452 | 9001 |
|---|---|---|---|---|---|---|
| 5 characters | 122 | 154 | 1232 | 112 | 143 | 1222 |
| 10 characters | 71 | 89 | 719 | 65 | 83 | 713 |
| 20 characters | 39 | 49 | 392 | 35 | 45 | 388 |
| shortest different ones | 230 | 285 | 1937 | 212 | 267 | 1923 |

These are for version 2. Version 1 allows up to 2 more. The shortest different ones are the 62
letters and digits, then names of 2 and 3 characters.

Not tested: real lines with less than 1500 bytes, such as mobile networks and PPPoE, and whether and
where fragments are dropped in practice.

## 17. Updates

Since version 1.3.0. ARCHITECTURE 7.7 explains the purpose and the risks. This section uses the
terms, functions and rules of sections 13 and 15 and describes the differences. In brief: `bok
update` makes a package with the content of a reply. A lighthouse reads it from a directory and
hands it to the node with this key, over the messages of section 15.6. The library checks it. The
app stores it, starts the node again with it, and goes back if no lighthouse answers.

### 17.1 Packages

No new package of Go is needed.

| Place | Addition |
|---|---|
| `enroll` | format of a package: make, read, check. Parser and checks are those of section 13.5 |
| `names` | the exchange in parts of section 15.7 for any content, not only a list. `Answer` and `Fetch` keep their behaviour |
| `config` | the section `bok_updates` |
| `node` | service of a lighthouse, questions of a phone |
| `libbok` | two functions |
| `cmd/bok` | `bok update`. `bok enroll -cert` also accepts a record (section 17.5) and takes its first certificate |
| `patches/` | the handler of section 15.6 also gets the certificate of the peer, one changed line |

```go
package enroll

// Update is a package that was read. Nothing in it is certain before Verify.
type Update struct {
	UpdateHeader
	/* unexported: the bytes */
}

type UpdateHeader struct {
	NodeKey [32]byte  // public, for whom it is
	Created time.Time // whole seconds
	Signer  [32]byte  // fingerprint of the CA certificate
}

// The header can be read alone, so that nobody fetches a package in vain.
func ReadUpdateHeader(data []byte) (UpdateHeader, error)
func (h *UpdateHeader) FindSigner(cas *cert.CAPool) (cert.Certificate, error) // step 4

func ReadUpdate(data []byte) (*Update, error)   // step 1 of section 17.3
func (u *Update) Verify(cas *cert.CAPool) error // steps 4 and 5
// Open decrypts and checks the content. present is the certificate in use.
func (u *Update) Open(nodeKey string, present cert.Certificate) (*Opened, error) // steps 6 to 9

// SealUpdate makes steps 7 to 9 with the plaintext before the encryption, and steps 1, 4 and 5 with
// the result. It cannot decrypt it.
func SealUpdate(p *Reply, present cert.Certificate, caKey ed25519.PrivateKey) ([]byte, error)

func UpdateDigest(p *Reply) ([32]byte, error) // for the state, section 17.5
func IsSameNode(a, b cert.Certificate) bool   // key, name and networks
```

The codes of the errors of `Verify` and `Open` are the words of section 17.8.

### 17.2 Package

A binary file, because it never passes through a clipboard or a message to a person. Integers are
big endian.

```
offset  size  content
0       8     "bokupd1" and a line break. The digit is the version
8       32    public node key of the receiver, X25519
40      4     time of creation, Unix time in seconds
44      32    fingerprint of the CA certificate of the signer
76      32    encapsulated key         \  result of HPKE Seal
108     ...   ciphertext with tag, 16  /
end-64  64    signature
```

At least 188 and at most 65536 bytes. The first 76 bytes are the *header*.

**Encryption.** HPKE as in section 13.5 with the same parameters, for the node key. `info` is `bok
update 1` followed by the header. So the content cannot be moved under another header.

**Plaintext.** That of section 13.5 without the signature. Its first 32 bytes are the public node
key instead of the hash of a request. Node key and time must be those of the header. The repetition
costs 36 bytes and leaves the parser as it is. The configuration can be empty: "the settings stay as
they are". This is reserved for computers, and the library refuses it as `settings`. There is no
field for later additions. Another content is another version.

**Signature.** Ed25519ctx with the key of the CA over everything in front of it, with the context
`bok update 1`. By section 13.5 it can never be valid as that of a certificate, and by its context
never as that of a reply or an invitation. As in a reply, the signer is the issuer of the
certificate in the package.

**Time of creation.** It is the version number of a package and only grows for one node. `bok
update` makes sure of that (section 17.5). Two packages for a node with the same time count as the
same one.

The header names the signer, so that the report can distinguish "unknown CA" from "damaged". It
names the node key and not its hash, because every member can see the key in the certificate anyway.

Size, measured with a prototype: 580 to 620 bytes and the settings, with one CA, 2 groups and 1 or 2
network keys. Settings for a phone with 7 hosts, 2 lighthouses, 2 relays and 3 firewall rules had
644 bytes, the package 1231. With 12 blocked fingerprints 2133, with 100 of them 8381. Nothing is
compressed, as in section 13.2.

**Test vectors,** calculated with an independent program in Python, whose X25519, Ed25519, HKDF and
ChaCha20-Poly1305 are written from the specifications. Keys, CA and certificate are those of section
13.10, also the ephemeral key of HPKE. The network tests contain a second implementation, which
makes the same first package byte for byte. The second package has a time one second later, the
second CA below behind the first one, a second network key `a0a1...bf`, and is signed by the first
CA.

```
plaintext of the first package
  8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b34498001020085308182a0
  1c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff1095511476adc8369
  db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc41ac21cce
  9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe8040200b1
  3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
  208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
  e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
  50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
  0101808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f626f6b3a207b7d0a
signature
  4387eeea0e60a66c3491ee21f68df64238d0d0738a83317f91de500bedfa8320473b67eb854c8bb5169c0f27
  03bfa6e0ef388595141cbe073438f17f53360c09
first package
  626f6b757064310a8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b344980
  8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d675dd574ed7789310b3d2e76
  81f3790b466c773b1521fecf36577958371ea52ff37c0cc0a9cac47713f52cacf0a09d737b6d7ecb9d915357
  bd6e34ff84d910e0c7858d1c44cd78589b12dfc4ccd75762879dd3231b21cac42c2ae0bef215b8d7ece942cc
  d15fc2815ec6074f7f99c1f36f7d6989dae8008874e441daa4c7fedb73086704c508480225b5eef3c8103603
  002a7b8fbaa415ec5e192f892d9d44524151f0e66b59f0e6b4b8d71e7647b90b88a29ad730608f4d76b84e5f
  88b111e5a737add452c19fd7afe7f9f50b39e91fc4ecf6a405e8146bbc969ecac3767c606fa2c3d1354df9af
  b1ce6dd29da29dd952bde5aff865579e03d4ef78cd495056816793fc4f736b0196ec2799066f3e73ba505597
  603ea0507a3b20e799f15c346015836743bbb1e0b21c7ee05b92490edd34e980f6940bfc687a665026b55aa7
  48ab0b20e682c3a436d035c97957ba0d03014b1990dd87383dd8982b92bffa12661bd7d62d5ec5b78a5b7394
  66dd511c82391926cfb3989d60770624e8bf6724ab6ec2b8735086a2974c9c857f23f99ce0d927bc4067744f
  c4bffd12b8e8eab1452fe4bb349dbe53e8f4029e7d3eb721cff0fc8069b34942ed124387eeea0e60a66c3491
  ee21f68df64238d0d0738a83317f91de500bedfa8320473b67eb854c8bb5169c0f2703bfa6e0ef388595141c
  be073438f17f53360c09
content in the state file, section 17.5
  86d6decbecf2543b7a7675c73e3c58ab1905fb390082c33182e8ed908d27373f
second CA certificate: version 2, next-net, 1767225600 to 2082758400, seed c0c1...df
  307fa01980086e6578742d6e65748401ff85046955b90086047c245f008220dde3bccec7f3a66a1115f45d72
  0f4dc135c3ae7c4e22dca38fdb1efd6a495ff88340ffee8a880fe9b6e6293d92961ccb67d27be148253964fd
  4248d40fa1e3c0df74ef3c3e8a9380fcb2f6df487f46c120f6bb17228b3ef48e24e8114b20ef98df00
second package
  626f6b757064310a8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b344981
  8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d675dd574ed7789310b3d2e76
  81f3790b466c773b1521fecf36577958371ea52fa3069d6ca0d0229596d1b1d155ac7d9d6661929b4c5fc1b9
  a37bf2a7511b75db7f2d3006f3bbd2322eae5f0d4305a2db8a318858fc7b4d9dc5003c86b711d14c8305f0e1
  2709217170df9c1e7ec8ce70954c77c78552c97c67a0779742bde7ae89f724af315e16cfb74f2cd701714096
  0714585ee5ea545e35289fafc0ee16849ff746fb571fe7febfdfcc2d0939190ead8d15f54d39c42c4e4c7bca
  9cd108175ba081b5cbb6566580eb06b432fb4446811538aed635b07e3d47d5d01fbb2945541d26c9dd6e4548
  7509f0e72f958632b1b8ef10264745a7e27eb8b71c869175ff4609cbb96e85a5924c2e079c0e99e7e7bbd169
  2b1fb278f24593ba77a37b4a6eef514f4c0fabff8f5bd0ae28eeb46702774e179e78c3dc4a80d4e1082918c4
  e6b7893c11fb9d1b488d1997faae0e9b3fad129a56d6eec664e921e3f42d7ca031726ccb31fdf23896e92e5b
  52c991699cc92d49da4ab164e4e9d162ee064dc389e0338245a7f39e81949030214c01996c70dcaa0bc7c8ef
  cd880711b7d836a17774ad76fb38f03702576ddbca91502ba9fe438cbb88a1acb94fd2f290f7e9469542cf6a
  c7eb70ebdc15d1b63519e8c41205c0199d0804cce60c5ef5e6292e3b004297ecfe00ed14cf7236aff01a5a99
  f38c549b332e5aa447b77dc7c44c5daf33501ebe0f112be4e80eef2d9f2d7512fe4d0ddf2314dcd4d84b107d
  c62f5202ecb0cb0af2d68d6d1c53855e2b58457ae77ce6eb8bf5ff38082e90197950d056c992135dfd7b44b5
  6372f6d9decb84540131cf74a37d860b8560bec5de7efa6495c7493da96a444fc1fb3f800f1cd1c5464dc173
  10e4545f598625a2a6b24157939f1e9a4ff8bd3055e089a3284ad177e004a6d7030f58e44235fd0c800d
content in the state file
  7ef152c1f2644ad6a5c1d062aabe16061ba84aaa5ed245650bbac2133b22ffbd
```

### 17.3 Checks in the phone

In this order. The first failure ends them. Steps 1 to 4 read only the header, and nobody without
the CA key gets beyond step 5.

| Step | Check | Problem |
|---|---|---|
| 1 | 188 to 65536 bytes, `bokupd1` and a line break. The size is checked before the first byte is fetched | `damaged` |
| 2 | the receiver is the own node key | `damaged` |
| 3 | the time of creation is greater than `seen` (section 17.9), not before the `NotBefore` of the certificate in use, and at most one day ahead of the own clock | none, the package is ignored |
| 4 | the signer is one of the CAs in `pki.ca` of the settings in use. An expired one counts, as in section 13.5 | `other_ca` |
| 5 | the signature | `damaged` |
| 6 | decryption | `content` |
| 7 | plaintext: steps 6 and 8 of section 13.5. Node key and time are those of the header, the issuer of the certificate is the signer | `content` |
| 8 | the certificate is not a CA, `VerifyCertificate` accepts it with the CAs of the package at its own `NotBefore`, and it has the own public node key | `certificate` |
| 9 | name, networks and unsafe networks are those of the certificate in use. The order of the networks does not count | `certificate` |
| 10 | the settings have no section `logging`, and `Library.Check` accepts settings, network keys and certificates, with the private node key. This includes the present validity and the block list | `settings`, or `certificate` for the codes `cert`, `cert_expired` and `cert_not_yet_valid` |

- **Groups may differ,** in both directions. This is how a change of groups reaches a phone. The
  certificate may also be the one in use, and the package can bring other CAs, as a reply can.
- **The end of the certificate is not compared** with that of the present one (ARCHITECTURE 7.7).
  `bok update` warns if it is earlier.
- **`NotBefore` in step 3** protects a phone that does not know the last time, after an import from
  files for example. A package is never older than the certificate in it, so one from before the
  certificate in use is certainly an old one. After an import this is less than `seen`: older
  packages with the same certificate, for example of the last month, are not recognised.
- **The clock in step 3.** A package made with a clock far ahead would otherwise use up all times
  until then, and the phone would need an invitation. The clock of the phone is good enough for
  this: with an error of more than two minutes it has no connection anyway. It takes the package
  when the time has come, or a corrected one before. Nothing is reported, because the lighthouse has
  already refused the file (section 17.7). There is no limit in the other direction, because a phone
  can have been off for months.
- **`logging` is refused** and not ignored, because the settings go to the app as unchanged text
  (section 12.6). `bok update` refuses it already. A thief of the CA key could otherwise bring the
  addresses of all peers into the log of the app.
- A panic in one of these steps is caught in the goroutine that opens the package, and counts as
  `content`. Otherwise a package that nobody can read would end the node after each start.

### 17.4 The node key for two purposes

Nebula uses the node key in the handshake `Noise_IX_25519_..._SHA256`. Here it is the key of an HPKE
receiver as well. The specification of Noise (revision 34, section 14) says that a static key pair
should not be used outside of Noise, and that doing it anyway "would require extremely careful
analysis". This is ours.

- **HPKE does not help against Noise.** A phone decrypts only packages with a valid signature (step
  5 before step 6). So nobody except the owner of the CA key gets an answer from HPKE about a value
  of his choice.
- **Noise does not help against HPKE.** An attacker with a recorded package could send its
  encapsulated key as his ephemeral key in a handshake, and hope to learn or to test the result of
  X25519 with the node key. The pattern of Nebula is `-> e, s` and `<- e, ee, se, s, es` (read in
  `flynn/noise` 1.1.0). Whether the phone is the initiator (`se`) or the responder (`es`), it always
  calculates `ee` with the same foreign key first, and both results go into the key before anything
  is encrypted or checked with it. The attacker does not know the private half of the encapsulated
  key, so he cannot calculate `ee`, and has no key with which he could test a guess.
- **Even a test would not help.** The proof of the KEM of HPKE assumes gap Diffie-Hellman, which
  allows the attacker such tests (RFC 9180 section 9.1).
- **Both use separate inputs of HMAC-SHA256.** In Noise the message is exactly the 32 bytes of the
  result. In HPKE, `HPKE-v1`, `KEM`, the number of the KEM and `eae_prk` stand in front of them. So
  a value from one side is never one of the other.

**Two conditions.** The node key gets no third use. And this section has to be checked again
whenever Nebula changes its handshake. In a pattern such as IK, a responder uses its static key
before `ee`, and the second point would no longer hold.

**There is no published proof for HPKE and Noise with the same key.** Read for this section, by us
or in the independent review: section 14 of the Noise specification, the parts of RFC 9180 about
security (it says nothing about other protocols), and of C. Patton and T. Shrimpton, "Security in
the Presence of Key Reuse" (CRYPTO 2019), the introduction and sections 6.3 and 6.5. Their proof for
a key shared between Noise protocols excludes the responder of IX. They know of no attack and leave
the question open.

**Rejected: a key of its own.** It would need new versions of request and invitation, and a list of
these keys at the administrator. It would be stored beside the node key, in the phone as in an
invitation, so a thief would get both. Its only gain is a simpler argument.

There is no forward secrecy (RFC 9180 section 9.7.4, ARCHITECTURE 7.7).

### 17.5 bok update

```
bok update -cert FILE -groups LIST -template FILE -out FILE [flags]
```

| Flag | Meaning | Default |
|---|---|---|
| `-cert FILE` | the record of this node, see below. A new certificate is added | required |
| `-groups LIST` | groups of the node. An empty value means none | required |
| `-template FILE` | complete settings of the node, rules of section 13.7 | required |
| `-out FILE` | the package. Its name must end in `.update` | required |
| `-duration TIME` | validity of a new certificate from now on | `8760h` |
| `-renew-after TIME` | age at which a certificate is replaced | `720h` |
| `-ca-crt`, `-ca-key`, `-keys` | as for `bok enroll` | `ca.crt`, `ca.key`, `keys` |
| `-ca-passphrase-file FILE` | file with the passphrase of the CA key in its first line, rules 1 to 3 of section 4.3 | the environment variable `NEBULA_CA_PASSPHRASE`, as for `bok-cert sign` |

No terminal is used, and no other argument is allowed. Like `bok enroll`, the command works on Linux
only. The file is the better way for the passphrase, for example with `LoadCredential` of systemd:
other processes of the same user can read the environment, and `systemctl show` prints that of a
unit.

**The record.** The file of `-cert` contains all certificates that were signed for one node, the
newest first. The first one is the *present* certificate. They all have the same public key for
Curve25519, name, networks and unsafe networks. A file with one certificate, from `bok-cert sign`,
`bok enroll` or `bok invite`, is a good beginning.

- **It is needed after a loss:** each certificate in it that has not expired has to go on the block
  list. `bok-cert print` and `bok invite -list` show all of them (tried).
- Expired certificates stay for one year after their end, so a wrong clock does not remove valid
  ones. Each one that is removed is printed. The file has at most 64 KiB, enough for more than 150
  certificates.
- It belongs to the program. Others may read it. Give it a stable name such as `phone1.crt`: the
  names of `bok invite` in `phones` contain the fingerprint of the first certificate only.
- If `-cert` is a symbolic link, the file behind it is the record, and the link stays.
- It cannot be used as `pki.cert` of a node, because Nebula accepts one certificate of each version.
- After a new invitation, the phone has a new key and needs a new record and a new package. The old
  record stays until its last certificate has expired. A timer that still uses the old one makes
  packages that nobody fetches. The report shows that by an old `asked`.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | a new package was written |
| 3 | nothing to do, nothing was written |
| 1 | failed. The old package is unchanged |
| 2 | wrong call. Other commands of `bok` use 1 for this, but a timer has to distinguish the two |

**Procedure**

1. Read the command line. **Lock before reading:** the directories of `-cert` and `-out` with
   `flock`, always in the same order, and only once if they are the same. Wait for at most 5
   minutes, since `bok invite` holds the lock of `phones` while it waits for an answer. Otherwise
   two calls could read the same record, and the certificate of one of them would be lost, so nobody
   could block it.
2. Read all files with the rules of section 13.7 for each kind.
3. Check the CA as in section 13.7. The present certificate must be accepted by `VerifyCertificate`
   at its own `NotBefore` with the CAs of `-ca-crt`, must not have expired, and must not be on
   `pki.blocklist` of the template. The older ones may come from an earlier CA.
4. Decide whether a **new certificate** is needed. It is if one of these is true, otherwise the
   package contains the present one. Few certificates mean few entries in a block list.
   - the groups differ from those of the present one, as a set
   - the present one was not issued by the first CA of `-ca-crt`, which signs
   - it is older than `-renew-after`, except if it already ends together with the CA and a new one
     would, too
5. Without a new certificate, compare with the last package, see below. If nothing has changed: exit
   code 3.
6. Check the template as in section 13.7, with the values of the certificate that the package will
   have. In addition there must be no section `logging`, and `bok_updates.fetch` must be set.
7. Determine the time of creation: the clock of this computer, which must not be behind the
   `NotBefore` of the present certificate, but at least one second more than that of the last
   package. The last one is the greater of two: the time in the state, and that in the header of the
   file in `-out`, if its signature is valid for a CA of `-ca-crt` and it names the key of this
   node. **More than one day after the clock is an error,** because lighthouses and phones refuse
   such a package.
8. Open the CA key. Sign the certificate if necessary: version and `NotBefore` as in section 13.7.
   Its end is that of `-duration`, but **always at most that of the CA, also with an explicit
   value.** Unlike in section 13.7 this is no error, because a timer passes the same value in the
   last year of the CA as well.
9. Make the package.
10. Write the record if there is a new certificate, then the package, then the state. Each is
    written to a new file whose name ends in `.tmp`, flushed, and renamed. Its mode is set through
    the open file, because somebody could have put a link in its place. Directly before renaming the
    record, read it again: if it is not the one of step 2, somebody else has changed it, and the
    program ends with an error. Modes: record and package 0644, whatever the umask is, state 0600.
    The package is encrypted, and the service of a lighthouse has to read it.
11. Print the result. The line about the certificate appears before the package is written, also if
    that fails afterwards: a new certificate is in the record by then. The exit code decides.

**Nothing to do.** The program cannot read its own package, because that is encrypted for the node.
So it keeps a file beside it, `FILE.state`, with one line: `bokupdate1`, the time of creation, and
the SHA-256 of `bok update content 1` and the plaintext with this time. The package is up to date if
the hash is right for the present content and the file in `-out` has this time in its header. The
hash covers the network keys, which nobody can guess, so it does not betray the settings.

Everything that is missing or does not fit leads to a new package, not to an error. This also makes
an interruption harmless: if only the record was written, the next call takes its first certificate
and signs no further one.

- **Copy the package to the lighthouses, never move it.** Without it, each call makes a new one, and
  each phone starts its VPN again each time.
- To offer a package again that a phone has given up (section 17.10), delete `FILE.state`.
- After a restore from a backup, copy the last package back from a lighthouse first. The report
  shows `used` newer than `offered` otherwise.

**Messages.** Stdout:

```
Certificate: nodes/phone1.crt, fingerprint 1cd91f924a7e..., valid until 2027-12-31 21:00 UTC
Package:     updates/phone1.update, 1231 bytes, created 2026-12-31 21:05 UTC
```

The first line begins with `Present certificate:` if no new one was signed. `Removed:` with a
fingerprint follows for each certificate that has left the record. Dates always have this form, also
in warnings and errors. With exit code 3 there is only `Nothing to do: updates/phone1.update,
certificate valid until 2027-12-31 21:00 UTC`.

| Warning, on stderr as `Warning: TEXT` | Case |
|---|---|
| those of section 13.7 about the template and the size (section 16.5) | not the one of section 16.3, since the groups are always given |
| `the certificate ends with the CA "NAME" on DATE, before the validity that was asked for` | also with exit code 3, as the only one of this table |
| `the new certificate ends before the present one, on DATE instead of DATE` | not if the CA is the reason |
| `bok_updates.fetch is false, this is the last package that the node takes` | |

| Error, on stderr as `bok: TEXT` | Exit code |
|---|---|
| `-cert is missing`, also `-groups`, `-template`, `-out`; `update accepts no arguments`; `-out: the name must end in .update` | 2 |
| `-cert: is one of the files that are written for -out`, also for `.state`, `.tmp` and other ways to write a path | 2 |
| `-renew-after: must be positive`, `-duration: must be longer than -renew-after`. Otherwise a certificate could end before it is renewed | 2 |
| `CERT: the certificates belong to different nodes` | 1 |
| `CERT: no certificate of a node`, `CERT: larger than 64 KiB`, `CERT: uses the curve P256, updates need Curve25519` | 1 |
| `CERT: was changed by another program` | 1 |
| `DIRECTORY: is locked by another program` | 1 |
| `certificate: expired, this node needs an invitation` | 1 |
| `certificate: was not issued by a CA in CA-CRT` | 1 |
| `certificate: is on the block list of the template` | 1 |
| `template: bok_updates.fetch is missing, the node would never ask again. Set it to true, or to false to end its updates` | 1 |
| `template: logging must not be set` | 1 |
| `clock: behind the present certificate. If the clock was wrong before, remove the first certificate from CERT and block it` | 1 |
| `clock: the last package was made at TIME, more than a day in the future`. Also if the clock was set back by more than a day, unless the error above comes first | 1 |
| `CA key: needs a passphrase`, `CA key: wrong passphrase or damaged file` | 1 |
| `the package is too large` | 1 |
| those of section 13.7 for files, CA, template and certificate | 1 |

After the error about a package in the future, set the clock right and delete package and state. No
phone has taken it.

### 17.6 Settings

A section of its own, next to `bok` and `bok_names`. Nodes up to 1.2.0 ignore it, as every unknown
section (tried).

```yaml
# phone                             # lighthouse
bok_updates:                        bok_updates:
  fetch: true                         directory: /etc/bok/updates
```

| Option | YAML type | Default | Meaning |
|---|---|---|---|
| `fetch` | `!!bool` | `false` | the node takes packages from its lighthouses. Only in the library, the program ignores it with a warning |
| `directory` | `!!str` | none | a lighthouse hands out the packages in this directory. An absolute path. The library ignores it with a warning |

- Rules for files, types, lines and errors as in section 15.2. Texts: `bok_updates: must be a
  mapping`, `bok_updates.NAME: unknown option`, `bok_updates.fetch: must be true or false`,
  `bok_updates.directory: must be an absolute path`.
- Warnings: `bok_updates.fetch is ignored, only the library fetches updates`, `bok_updates.directory
  is ignored in the library`, and `bok_updates.directory is ignored, this node is no lighthouse`.
- `directory` takes effect with a reload. In the program, an invalid section is logged as `The
  bok_updates section cannot be used, the previous settings stay active`, and the reload counts as
  failed.
- `bok invite -settings` does not write the section. Whoever wants updates adds `fetch: true` to
  `phone.yml`. This is the permission of the administrator. `bok_check` reports it in the field
  `updates`. The app shows it before joining, and offers the user a choice only then (section 17.9).
- **A package without `fetch: true` would end the updates of this phone for good,** and going back
  would not notice it. So `bok update` refuses a template without the option and accepts an explicit
  `false` with a warning.

### 17.7 Lighthouse

**Directory.** At the start and in each reload, the node reads all files in `directory` whose name
ends in `.update`. Subdirectories do not count. Each must be a regular file of at most 65536 bytes,
opened as in section 15.8. The lighthouse makes checks 1, 4 and 5 of section 17.3 with its own
`pki.ca`, and refuses a time more than one day ahead of its clock. It keeps the packages in memory
by node key.

- **Lighthouses do not distinguish between phones and computers.** They offer a package to the node
  whose key it names. Whether a node takes it is decided by its own settings.
- **Names of the files have no meaning.** Names of nodes cannot serve as file names in general.
- At most 4096 files and 16 MiB together. Two files for one node: the one with the greater time
  counts.
- A file that is unusable, too much, or older than another one for the same node is left out and
  reported. **The reload counts as failed then,** so `bok ctl reload` ends with exit code 1 and the
  timer of the administrator notices it. Everything else of the reload is in force, above all all
  other packages and a new block list. At the start there is only the log, because a lighthouse must
  not stay down for this.
- The problem of a file is one of these texts, or that of the operating system: `damaged`, `not
  signed by a CA of this network`, `made more than a day in the future`, `not a regular file`,
  `larger than 64 KiB`, `another file for the same node is newer`, `another file for the same node
  has the same time`, `more than 4096 files`, `all files together have more than 16 MiB`. A symbolic
  link is `not a regular file`. If the directory itself is missing or cannot be read, its path
  stands in place of the file, no package is handed out, and the reload counts as failed. The log
  contains the first 16 of them and the number of the others.
- The administrator copies a file to a name with another ending, renames it, and then reloads.
- The service runs as the user `bok` and needs only to read. `bok.service` needs no change.

**Answers.** The handler gets the certificate of the tunnel and looks for a package with its public
key. Another certificate for the same key also gets it: it belongs to the same device, or to
somebody who has its private key and could decrypt the package anyway. A lighthouse answers every
question, also without `directory`, with "nothing new". So a phone sees that it was reached, and
does not repeat its question in vain.

**Report.** For each node key, the lighthouse remembers what the last question said, in memory only,
for at most 4096 nodes. A phone that is awake asks at least every 75 minutes, so the table is soon
complete again after a restart. `since` says how old it is.

`bok ctl bok-updates -json`:

```json
{
  "since": "2026-12-31T04:00:00Z",
  "directory": "/etc/bok/updates",
  "nodes": [
    {"key": "8f40c5ad...", "name": "phone1.bok", "addrs": ["10.20.30.7"], "fingerprint": "1cd9...",
     "expires": "2027-12-31T21:00:00Z", "offered": "2026-12-31T21:05:00Z",
     "used": "2026-12-31T21:05:00Z", "problem": null, "problem_with": null,
     "asked": "2026-12-31T21:40:12Z"}
  ],
  "files": [{"file": "old.update", "problem": "another file for the same node is newer"}]
}
```

- One entry for each package and for each node that has asked, sorted by name, then by key. `key` is
  the public key as `bok-cert print` shows it.
- `name`, `addrs`, `fingerprint` and `expires` are those of the certificate **in the tunnel** of the
  last question. If the node has not asked, `name` and `addrs` come from the certificate of this key
  in the store of section 15.8, if there is one, and the two others are null.
- `offered` is the time of the package in the directory, `used` that of the settings in use,
  `problem` and `problem_with` as in section 17.8. Each can be null.
- **For a monitor:** the newest `asked` of all lighthouses counts. An alarm is due for `unreached`,
  for a phone that has not taken a package for long, and for **each time in `offered`, `used` or
  `problem_with` that the administrator's own list does not contain.** Then somebody else has
  signed.
- `used` greater than `offered` means that this lighthouse has an old file.
- The report comes from the phone. Whoever may use the socket of `bok ctl` sees when each phone was
  online.
- Without `directory`, `directory` is null and `offered` is null everywhere. On a node that is no
  lighthouse, `since` is null as well, and both lists are empty.

As text, without `fingerprint`, and with `key` only for a node without a known name, which has a
hyphen in its place. Fields that are null are left out:

```
packages: 1 in /etc/bok/updates, questions since 2026-12-31T04:00:00Z
phone1.bok  10.20.30.7  until 2027-12-31T21:00:00Z  offered 2026-12-31T21:05:00Z  used 2026-12-31T21:05:00Z  asked 2026-12-31T21:40:12Z
file "old.update"  problem another file for the same node is newer
```

`problem` and `with` follow behind `asked`. Without `directory` the first line begins with
`packages: no directory`, and on a node that is no lighthouse the only one is `updates: this node is
no lighthouse`. Everything passes the filters of section 15.8.

### 17.8 Messages

Two new kinds of the message of section 15.7. Nodes with 1.2.0 do not answer kind 3 (tried), nor do
those with 1.1.0 (read), and those with 1.0.0 drop the whole message (read). Header and answers are
those of section 15.7, with a package in place of the list. Kind 3 is the question, kind 4 the
answer. The question has more fields:

```
offset  size  content
0       50    as in section 15.7, with kind 3
50      4     used: time of the settings in use, 0 if not known
54      4     seen: greatest time that the node needs no more
58      1     problem: number from the table below, or 0
59      4     time of the package with this problem, or 0
63      ...   zeros, ignored
```

| Question | Answer |
|---|---|
| there is no package for this key, or its time is not greater than `seen` | offset 0, hash of zeros, length 0, no part: nothing new |
| otherwise | as in section 15.7. The first question has a hash of zeros, so the package begins at once |

- An answer is never longer than its question, because a part still has at most n - 50 bytes. The
  lighthouse needs no memory for an exchange.
- **Lengths.** The first question has 126 to 350 bytes, so its answer always contains the whole
  header of the package. Further ones have 600 to M. If M is less, the rule of section 15.7 applies.
- **Fetching** follows section 15.7 with 65536 as the limit for the length. After the first part the
  node makes steps 1 to 4 of section 17.3 and ends the exchange if one fails. At the end the hash
  must be right. Then the other steps follow. The total length of each answer counts for this answer
  alone, so another one in a later part is noticed by the hash or by a part of the wrong length.
- Measured between two nodes on one computer, with random lengths: 1300 bytes take 3 questions, 2200
  take 4, 8400 take 11 or 12 and 65536 take 83 to 85. At 250 ms each, the last one needs 21 seconds.

| Number | Problem | Set by | Meaning |
|---|---|---|---|
| 1 | `asking` | app | the user has not answered yet |
| 2 | `declined` | app | the user does not want it |
| 3 | `unreached` | app | no lighthouse answered with it, the old settings are in use |
| 4 | `storage` | app | it could not be stored |
| 5 | `activation` | app | the same as `unreached`, but the last try ended with a crash |
| 6 | `off` | library | the user or the settings do not allow updates |
| 16 | `other_ca` | library | section 17.3 |
| 17 | `damaged` | library | |
| 18 | `content` | library | |
| 19 | `certificate` | library | |
| 20 | `settings` | library | |

A lighthouse shows an unknown number as `code N`.

**Which problem a question names.** There is room for one:

1. To a lighthouse whose last package failed in steps 1 to 5: `other_ca` or `damaged`, with a time
   of 0. **Nobody else hears of it, and this time is never used for anything.** It is not signed. A
   hacked lighthouse could otherwise pretend a package from the far future, and the phone would tell
   all others that it needs nothing more.
2. Otherwise `off`, with a time of 0.
3. Otherwise the problem with the greater time: the one of the app, or the last one of steps 6 to
   10.

A problem ends when `used` has reached its time.

**The certificate of the peer.** The handler of section 15.6 gets it as a further argument:

```go
type BokHandler func(peer *cert.CachedCertificate, from []netip.Addr, message []byte) (reply []byte)
```

`hostinfo.GetCert()` returns it, with its fingerprint. It is the one of exactly this tunnel. Asking
`Control` for the certificate of an address could return that of a newer tunnel. The handler must
not change it, and must not call `MarshalForHandshakes` (section 16.5).

### 17.9 Phone: asking

**When.** The node asks each lighthouse of `AskedLighthouses` (section 15.9) in a *search*. It asks
at once, after 10 and 30 seconds, then every minute (90, 150 seconds and so on), and from 10 minutes
on every 10 minutes. **Only the answer of a lighthouse to a question for updates ends the search**,
with the exception below. A slow handshake would otherwise look like broken settings (section
17.10), and a question that was sent before there was a network would be lost. A search begins

- when the app calls `bok_update_begin` for the first time after a start
- when a later call changes `ask` from 0 to 1, because the user expects that something happens then.
  Every other later call, also with the problem `asking`, changes only the next question
- when 60 to 75 minutes have passed since the last answer that ended one, a new random number each
  time
- after `bok_rebind`, if the last answer is more than 10 minutes old, or if a question or a transfer
  is waiting
- with a new lighthouse after a reload

During a search, `bok_rebind` leads to a question at once. The first answer of a lighthouse about
names in this run begins the search anew: there is a way to it now, and the time before says nothing
about it. Questions that have waited for more than one second are given up for both. The times above
count from the beginning of the search, so a question in between takes the place of none. A transfer
that breaks off is begun again after 10 minutes, but only once in a row, because a hacked lighthouse
could do it each time.

**Lighthouses that know no updates** (version 1.2.0 and older) answer about names, but never about
updates. A phone would ask them every 10 minutes for ever. So if in this run there was an answer
about names and none about updates, the search ends with the first question after 10 minutes, and
from then on there is one question every 60 to 75 minutes, without a search. An answer about updates
ends this state until the next start. The events above begin a new search as always. If nobody has
answered anything, the search goes on.

After the search, a goroutine looks once a minute at `CLOCK_BOOTTIME`, which also counts the time
asleep. Go's timers stand still while the phone sleeps, so it looks after one minute of being awake
in total. It wakes no phone. **How often a phone gets this far in a night is not measured.**

**One attempt** for each lighthouse, at the same time, with the repetitions and the end of section
15.9: after 1 and 3 seconds, 7 seconds for each question, 120 seconds in total. Each finished
package goes through section 17.3 by itself. The first one that is newer wins, a later one replaces
it only if it is newer still. If two lighthouses have the same package, it is fetched twice.

**A lighthouse with an unusable package** (`damaged`, an answer that makes no sense after more than
1 KB, or a content that changes during the exchange and ends with a header that fails in step 3) is
asked again after 24 hours or after the next start. All others are asked as before. An exchange that
only falls silent has no such consequence, because that is what a bad network looks like. "Nothing
new" during an exchange ends it without a consequence: the package was removed.

**Without permission,** that is with `ask` 0 or without `fetch: true`, there is only the search
after the start or with a new lighthouse. The node fetches nothing, and names the problem `off`. So
the app learns that a lighthouse was reached, and the administrator that this phone takes no
updates. This search ends with the first question after 10 minutes at the latest if a lighthouse has
answered anything in this run. After an answer about names only, `bok_rebind` begins a new one.

**The two times.** The app stores them for good and passes them after each start.

| Time | Meaning |
|---|---|
| `used` | time of creation of the settings with which the node runs |
| `seen` | greatest time that needs no further attention. Never less than `used` |

| Case | `used` | `seen` in the app |
|---|---|---|
| enrolment, invitation, renewal with them | `created` of the reply or invitation | the same, also if it was greater before |
| import from files | NULL | NULL. `NotBefore` in step 3 protects |
| *new* is stored and runs | time of *new* | time of *new* |
| *old* runs while *new* is still stored | time of *old* | time of *new* |
| *new* was given up, `unreached` or `activation` | time of *old* | time of *new* |
| `declined` | unchanged | time of the package |
| `asking`, `storage` | unchanged | unchanged, so it is fetched again after the next start |
| refused in steps 1 to 5, or too far ahead | unchanged | unchanged |
| refused in steps 6 to 10 | unchanged | unchanged |

**A `used` or `seen` more than one day ahead of the clock** counts as unknown in the library. The
clock at the time of each question and check counts, because that of the phone can be wrong at the
start, and is right once there is a connection. Such a time comes from a reply or an invitation that
was made with a wrong clock, and would otherwise end the updates for good.

**Within one run** the library also remembers the greatest time of a package that has passed step 5,
whether it was given to the app or refused later. It uses the greatest of this one and the `seen` of
the app. So nothing is fetched twice in one run, and only a CA can raise this value. After a new
start a refused package is fetched and checked once more, for example when the clock of the phone is
right again.

**The choice of the user** for each network is a matter of the app:

| Choice | Behaviour of the app |
|---|---|
| automatic | takes a package over at once, unless it needs a question |
| ask | reports `asking` and asks before it does. It does not store the package meanwhile |
| off | passes `ask` 0 |

After an invitation or reply with `fetch: true` the choice is "automatic", and the page before
joining says so.

**A question is always needed** if `bok_check` of the new settings differs from what the user has
confirmed in: routes, `dns`, the zone, the search domains, or "all traffic". Addresses cannot differ
(step 9). Everything else is taken over silently, also groups, firewall, block list and fixed names.

**A change of lighthouses or CAs** is named in the field `changed` of the event. The app shows a
line with the date on the page of the network, without a notification. It is a chance to notice a
stolen CA key.

### 17.10 Taking over and going back

**Always a new start of the node,** never `bok_reload`, also on the way back. ARCHITECTURE 7.7 has
the reasons. After a new start a foreign CA, an unknown network key and a wrong address of the
lighthouse fail as they should, also if the node had crashed and the lighthouse still had its old
tunnel (tried in the review).

**Reached** means: a lighthouse of the settings has *answered* a question of this run, one for
updates or one for names. **A tunnel is not enough:** if the lighthouse begins the handshake, the
phone has one although the lighthouse refuses its certificate (tried).

**The app** keeps two versions of a network during a change, encrypted: *new* and *old*. The first
package after a normal time makes the present version *old*. Beside them it stores which one runs,
its waiting time and the time counted, the failures of *new*, how its last try ended, and since when
it rests. "Start" below means: start the node with this version, then call `bok_update_begin`.

- **The waiting time** is 5 minutes awake with a network without `reached`, counted by the app over
  all starts, so that a user who switches the VPN off and on does not begin again. It grows to 10,
  20, 40 and 60 minutes, but only with a change that happens because it was over, not with the one
  from *old* to *new* after `reached`. `reached` with *old* and a change of the network set it back
  to 5, the latter without touching the time counted. **`reached` with *new* clears neither of
  them.** It only stops the counting for this run and begins the 2 minutes of the table. Otherwise a
  *new* that is reached and then crashes each time would never lead back.
- **A crash** counts as 40% of the present waiting time, also after `reached`. The same applies if
  `bok_start_names` returns an error, or if the node ends by itself with a reason. So the third one
  always leads to the other version. A fixed time would not: with a long waiting time, the app would
  switch the VPN off before *old* starts, because it gives up with the sixth crash within 10
  minutes. This count of its own starts again only with the change from *new* to *old*. Otherwise
  two versions that both crash would start each other for ever.
- **What has nothing to do with the settings does not count:** another VPN app has taken over, the
  key store is not available, the storage is full, the tun device cannot be created. The version
  stays, and the app shows the reason.

| Runs | Event | Action |
|---|---|---|
| one version | `update`, no question or answered with yes | store it completely as *new*, flush, start *new* |
| one version | storing fails | problem `storage`. Nothing has changed |
| *new* | `reached`, and then 2 minutes awake without a crash | delete *old*. Done. In these minutes only crashes lead back, so nobody gains anything by blocking the network, and an `update` waits |
| *new* | the waiting time is over | problem `unreached`, or `activation` after a crash. Start *old*. If `bok_check` refuses *old*: go on with *new*, and count again from 0 |
| *old* | `reached`, first time | start *new* again. The network is good now, so this try counts more |
| *old* | `reached`, second time | *rest*: stay with *old*, also over new starts. `reached` means nothing meanwhile. After the next change of the network, or after 24 hours: start *new* |
| *old* | `reached`, third time | delete *new*. Given up, the problem stays |
| *old*, not resting | the waiting time is over | start *new*. This is no failure of *new*, because *old* reached nothing either |
| *old* | a newer `update` | as in the first row, with the same question. The former *new* is replaced only when the newer one is stored completely. Its failures are 0 |
| any | the phone or the app starts, the user switches the VPN off and on | go on with the version that ran, and with the time counted |
| any | the user changes the choice to "ask" or "off" | the change goes on |
| any | reply, invitation, import, or the network is deleted | *old* and *new* go, the times are set as in section 17.9 |
| any | `bok_check` refuses *new* when it should start | given up at once: delete it, problem `activation`, start *old*. Not with `cert_not_yet_valid`, which is a matter of the clock: start *old* and keep *new* |
| any | `bok_check` refuses *old* when it should start | start *new* |
| any | `bok_check` refuses both | nothing is deleted. With `cert_expired` an invitation is needed. With `cert_not_yet_valid` the text is "check the clock", and the app does not try again in the background |

- **At each moment one complete version is stored that has worked.** *old* is deleted only after
  `reached`. So a loss of power does no harm.
- **The old version goes soon after the first contact.** Otherwise a blockade could force a phone
  back to an old key or block list later.
- **What the user has confirmed belongs to each version,** otherwise the app would ask on the way
  back. The name of the network, the apps outside of the VPN, the agreement about names and the
  choice about updates belong to the network and stay in every update.
- **Giving up needs three failures** with a good network in between, so a blockade or a train ride
  only delays the package.
- Not found: a wrong address of another computer, a relay or a second lighthouse, and what
  ARCHITECTURE 7.7 names.
- The new settings need a lighthouse that answers, so one with this version, or one with 1.1.0 or
  later and names. Otherwise every package is given up.

The table was played as a small program in 32 situations with random networks, crashes and
blockades, most of them 2000 times. Good settings were given up at most once in 2000. Settings that
reach no lighthouse, or crash within 2 minutes after each start, never stayed. The VPN was switched
off only when both versions crash after each start. While *old* reaches nothing either, both go on
alternating. A crash that comes later after `reached` is not noticed.

### 17.11 Library

`BOK_INTERFACE` stays 1. `bok_version` gets `"update": 1`. Both functions work with a node that was
started by `bok_start_names`.

```c
/* Tells the running node which settings it uses and lets it ask for updates. To be called after
 * each start, and again when ask or problem has changed. used, seen and problem_with are times as
 * in "created", or NULL. ask is 1 if the user allows updates, otherwise 0. problem is NULL or
 * says why the update of the time problem_with is not in use. Returns NULL or an error text. */
char *bok_update_begin(const char *used, const char *seen, int ask,
                       const char *problem, const char *problem_with);

/* Waits for the next event of the node and returns it as JSON. Returns NULL when the node ends, and
 * at once without one. An update contains private keys. */
char *bok_update_wait(void);
```

| `event` | Further fields | Meaning |
|---|---|---|
| `reached` | none | section 17.10. Once in each run, and always before the first `update`. If it happened before `bok_update_begin`, it comes at once then |
| `update` | `created`, `changed`, `config`, `keys`, `pki` | a package has passed section 17.3. The last three are as in the result of `bok_enroll_open`, with the private node key, and go unchanged into the functions of the library. `changed` is a list with `ca` if the set of CAs differs, and `lighthouses` if `lighthouse.hosts` or their entries in `static_host_map` do. An IPv4 address and its form in IPv6 are different ones there, as for Nebula |

- Both functions fail or return at once in every state but `running`, and with a node that was
  started by `bok_start`. Only `bok_update_wait` also waits during the start. It belongs into a
  thread of its own, like `bok_wait`. Before the first `bok_update_begin` it only waits. Each event
  goes to one call. An `update` that nobody has fetched yet is replaced by a newer one. Each package
  comes only once in a run, so the app keeps it in memory for the case that the user allows it
  later.
- The app stores the last problem with its time and passes it after each start, until `used` has
  reached this time. The lighthouses would otherwise forget the reason with the next start.
- Within a run, a later call never lowers `seen`. After `bok_reload`, `fetch` and the certificates
  of the new settings count at once.
- Times are texts such as `2026-12-31T21:05:00Z`. Every `ask` other than 0 counts as 1. Errors:
  `used: not a time`, also `seen` and `problem_with`; `problem: unknown` for a word that is not one
  of the app in section 17.8; `problem: needs a time`; `no node with names is running`.
- "In use" has no function of its own: the first call with the new `used` says it. The app calls it
  when the settings are stored and the node runs with them.
- The result of `bok_update_wait` contains secrets, as that of `bok_enroll_open`. It is never
  logged.
- Before `bok_stop` and `bok_wait` return, `bok_update_wait` has been released.
- The data of the app are in no backup of the system (confirmed by its developers). A phone with
  restored data would take an older package from a hacked lighthouse.

Log: info `An update is available` (`created`, `lighthouse`), warn `An update was refused`
(`created`, `lighthouse`, `problem`), info `A lighthouse has answered`, with every node that was
started by `bok_start_names`, also without the section `bok_updates`. On a lighthouse: info `Updates
are handed out` (`packages`, `directory`), warn `A file with an update cannot be used` (`file`,
`error`) and `More files with updates cannot be used` (`count`). On both: error `A message about
updates cannot be handled`, on a phone also `Updates are no longer fetched`, after a panic. Never a
content.

### 17.12 Network key, CA, lost phone

**Network key.** The steps of ARCHITECTURE 7.2 with packages. The first key is the one for sending:

| Step | Lighthouses and computers | Phones |
|---|---|---|
| 1 | old, new | |
| 2 | | package with new, old |
| wait | until the report shows step 2 in use for all, or as long as possible | |
| 3 | new, old | those without step 2 are cut off and need an invitation |
| 4 | | package with new |
| 5 | new, as soon as the report shows step 4 in use for all | |

| Phone | Lighthouse | Contact (tried with two nodes) |
|---|---|---|
| new, old | old | no |
| new, old | old, new | yes |
| new, old | new, old | yes |
| new, old | new | yes |
| **old** | **new, old** | **no** |

Because of the last row, the waiting time belongs before step 3.

**CA.** `OLD` and `NEW` are the certificates of the two CAs. The certificate in the package is
always issued by the first one.

| Step | For a phone | Condition |
|---|---|---|
| 1 | `-ca-crt` with OLD, NEW and the key of OLD. The certificate stays the same | |
| 2 | `-ca-crt` with NEW, OLD and the key of NEW. This signs a new certificate | the report shows step 1 in use at this phone |
| 3 | `-ca-crt` with NEW | step 2 is in use at this phone, and no node uses a certificate of OLD |

All computers have both CAs from step 1 on. They get certificates of NEW after step 1 is in use
everywhere, one lighthouse last of all.

| Phone that is off | Result |
|---|---|
| from before step 1, back before OLD ends | connects to the lighthouse that still has a certificate of OLD, gets step 1, then step 2 |
| the same, but step 2 was published too early | refuses it, the report shows `other_ca`. As long as OLD is valid, make a package of step 1 for it again |
| the same, but no lighthouse has a certificate of OLD any more | needs an invitation |
| from after step 1, back before OLD ends | connects everywhere and gets step 2 or 3, signed by NEW |
| until after the end of OLD | its certificate has ended with OLD: needs an invitation |

In the last year of OLD, every new certificate ends with it. `bok update` then stops renewing by
age, because it gains nothing, and warns with each call when the CA ends. Changes of groups,
settings and keys still work until the last day.

**Lost phone.** Put all fingerprints from its record on the block list of all lighthouses and
reload. A lighthouse closes the tunnel then, and hands out nothing more. After that, change the
network key. The other order does not help (ARCHITECTURE 7.7), and the advice of `bok invite` has to
say so.

**Withdrawn groups.** Publish the package, wait until the report shows it in use, then block the
earlier certificates. In the other order the phone cannot fetch any more. If it does not follow in
time, block them anyway.

### 17.13 Required tests

The vectors of section 17.2. For the other direction an independent program opens what `SealUpdate`
makes.

Without a network:

- Each row of section 17.3 alone, with the reported word. Every changed byte and every shorter
  length of a package is refused. A panic in a step. A fuzz test for `ReadUpdate`, and one for the
  plaintext.
- A reply or an invitation with the same content is refused, and a package as either of them.
- The end of the certificate: earlier, equal, the same certificate.
- `bok update`: each row of the tables, exit codes, each reason for a new certificate, nothing to
  do, an interruption after each file, a missing and a damaged state. Two calls at the same time
  that both need a new certificate: both are in the record. A record that somebody else changes. A
  clock that goes back or ahead, a foreign file with a time in the far future in `-out`. The last
  year of a CA with an explicit `-duration`, with and without changes. The passphrase from both
  places. No secret in the output or in the state.
- Settings: each error and warning, and `updates` in `bok_check` with each value and without the
  section.
- Directory: each kind of unusable file, two files for one node, limits, a pipe, a file that changes
  while it is read. The exit code of `bok ctl reload`, and that the other parts of the reload are in
  force.
- Messages: length of the answer never above that of the question, for all lengths. Hostile answers
  as in section 15.14. Numbers as `uint32`, also with 32 bits.
- **A lighthouse with a time of 0xFFFFFFFF and a wrong signature:** the others still deliver, and
  nobody hears of this time.
- A package 23 and 25 hours ahead: the lighthouse refuses the second one, the phone ignores it from
  another lighthouse after the first answer, takes a corrected one, and this one when its time has
  come. The same for `used` and `seen`.
- Asking: times with a clock of the test, sleep, `bok_rebind`, silent lighthouses. `ask` changed
  from 0 to 1 asks at once, a later call with `asking` does not. Each event in each state of the
  search, with the time until a waiting package arrives. An answer about names before one about
  updates, and `bok_rebind` with a question on its way. Each row of the table of `used` and `seen`,
  also after a new start.
- `bok_update_wait` with the end of the node, several threads and a new start, with the race
  detector. `reached` before `update`, and with `ask` 0.

In isolated networks, with a small program in place of the app:

- Package for a phone, automatic, report on both lighthouses. New groups pass a firewall rule that
  refused the phone before.
- One lighthouse with an old package, one with none, one with damaged data, one without `directory`.
- Each row of the table in section 17.10, also with `SIGKILL` at each step of the app. A crash with
  *new* 10 seconds, 110 seconds and 3 minutes after each start, a *new* that always crashes while
  the lighthouses are down as long as *old* runs (the VPN must stay on), a node that ends by itself,
  a start that fails for another reason, lighthouses that are down during the change and come back,
  an *old* that has expired, a phone that is reached on the second try, a user who switches the VPN
  off and on every 3 minutes.
- A lighthouse that refuses the certificate of the phone but begins handshakes: not `reached`.
- The tables of section 17.12, completely, also with phones that are off.
- Lighthouses with 1.0.0, 1.1.0 and 1.2.0, and phones with these versions at a lighthouse with
  updates.
- A blocked phone gets nothing. Nobody can make a lighthouse send more than he sends himself.

In the app, on a real phone: a night of sleep, a change of the network during a change of settings,
a locked screen, restored data.

### 17.14 Experiments

Done on Linux amd64 with version 1.2.0 and prototypes outside of the repository, some of them by the
reviewers. The results stand where they are used and are marked as tried or measured. In addition:
`crypto/hpke` works with a node key of Nebula from its PEM form, content under another header is not
opened, and verifying and opening a package takes 0.1 ms each.

Only read, not tried: the analysis in section 17.4, 1.0.0 and 1.1.0 with kind 3, the timers of
Nebula, and the behaviour of the service in the unit of systemd. Not known: how often a sleeping
phone asks.

### 17.15 Order of the implementation

1. `enroll`, vectors, `bok update`. Useful alone: the package can be looked at and tested.
2. Exchange, settings, lighthouse, `bok ctl bok-updates`, patch.
3. Library: asking, checks, the two functions.
4. App.
5. Documents: README, manual pages, `bok.h`, examples, changelog. The field `update` in
   `bok_version` comes last.

Steps 1 and 2 can be done at the same time as step 3.

### 17.16 Left out

| Left out | Reason |
|---|---|
| Computers | second step, ARCHITECTURE 7.7 |
| Taking over by a reload | hides mistakes. Possible later without a change of the format |
| Service for expired certificates | decided by the owner |
| Delay for sensitive changes, or two lighthouses that must agree | against a stolen CA key. Decided: not in the first version. The report shows such a change |
| A new node key by an update | needs an answer of the phone to the administrator. An invitation does it |
| One command for all nodes | a loop in the shell does the same |
| Part of the settings in a package, or changes instead of the whole | "always complete" is what makes it reliable |
| `bok_updates` in `bok invite -settings` | updates should be a decision |
| Automatic blocking of old certificates | a mistake would cut off phones |

## 18. Changes of the network

Since version 1.4.0. ARCHITECTURE 7.8 has the purpose. In brief: after a change of the network, the
node watches its tunnels. One that sends but hears nothing gets a new handshake at once, instead of
after the 15 to 20 seconds that Nebula needs to notice it. All others are left alone.

Facts about Nebula were read in version 1.12.0. What was also tried is in section 18.8.

### 18.1 Packages

| Place | Addition |
|---|---|
| `internal/node/renew.go` | chooses tunnels and begins handshakes. Nothing in it is specific to Android |
| `internal/transport/arrivals.go` | notes for which tunnels packets arrive |
| `patches/` | the functions `TestTunnelsInUse` and `CloseTunnelThrough` of `Control` in `bok.go`, 41 lines (sections 18.2 and 18.4). They do nothing unless they are called |

```go
package transport

// Watch replaces the tunnels, by Nebula's local index, whose arrivals are noted.
func (t *Transport) Watch(indexes []uint32)
// Heard reports whether a packet has arrived for a watched tunnel since the last call.
func (t *Transport) Heard(index uint32) bool
```

`Node.Rebind` (section 15.9) also starts the watching. The library calls `Control.RebindUDPServer`
before it, so the lighthouses learn the new address first. The C interface and the wire format do
not change.

**Arrivals.** Nebula does not tell whether a tunnel receives anything. Bok sees the header of each
packet before Nebula does, so it can note the index of the tunnel, for a relayed packet that of the
packet inside. Handshakes and `recv_error` do not count. Nebula has not checked the packet yet, so
this is only a hint. Somebody on the path who repeats recorded data packets could make a dead
tunnel look alive, and the node would then be as slow as 1.3.0. He could drop all packets just as
well. If nothing is watched, a packet costs one atomic read more.

### 18.2 Which tunnels

`Node.Rebind` notes all tunnels of this moment. Left out are tunnels that carry those of other
peers (`CurrentRelaysThroughMe` is not empty): a second tunnel to a relay would have to take the
relayed ones over, which Nebula does only at its next check, and only if they were in use. A relay
usually has an address that works everywhere, so its tunnel follows by itself. One that was reached
by an address in the LAN is found dead by Nebula's timers, as before. Lighthouses are no exception
otherwise. They confirm each message about the own addresses, so their tunnels prove at once that
they work. One that was reached by a private address and has a public one as well gets its
handshake like every other peer.

| Tunnel | What happens |
|---|---|
| in use: something was sent or has arrived since Nebula's last check, which is at most 5 seconds ago | the node sends a test packet through it at once |
| any other | nothing until somebody uses it. Then it is judged like the others, also an hour later |

The test packet is the one that Nebula uses itself, and every version answers it. It is needed when
a phone only receives, such as a film from a computer at home: nothing arrives any more, so the
phone has nothing to answer and sends nothing either, until the timers of the peer find the dead
tunnel (tried: 17 s). Nebula has a mark for the traffic of each tunnel, but no function that reads
it, so the patch adds one:

```go
// TestTunnelsInUse sends a test packet through each tunnel with traffic since Nebula's last check of it.
func (c *Control) TestTunnelsInUse()
```

Nebula clears the mark with each check. So a tunnel is missed if the check came between its last
packet and the call, which is likely only if the call comes seconds after the change, or if there
was little traffic. It then works again with the next packet that the phone sends.

### 18.3 When a handshake begins

The node looks at the watched tunnels every 100 ms, and once a second if the last change is more
than 10 seconds ago and nothing was sent or has arrived since. Otherwise one of these leads to a
handshake:

| Reason in the log | Condition |
|---|---|
| `silence` | nothing has arrived for 0.5 s after a packet was sent. If there is silence again in the new tunnel, after 0.5, 1 and 2 s. In a tunnel in which something has arrived since the change, it takes two looks with sent packets, because the last packet of a conversation has no answer |
| `relayed` | the tunnel was relayed when the network changed: with its first use, because the peer is often in the same LAN. Or it became relayed through a handshake for silence: 2 seconds later, because the relay answers sooner than the peer's router opens (`punchy.delay`, 1 second). Once for each change, and not if the tunnel is direct by then |

| Limit | Value |
|---|---|
| handshakes for a peer after one change that succeed | 4 for silence, 1 for the direct way. Normal are 1 or 2 |
| new handshakes in one look | 8, the others follow in the next one |
| end of the watching | 30 s after the first use, or when the tunnel has ended |

The handshake is `Control.CreateTunnel`, which is Nebula's `StartHandshake`. It works beside the
tunnel that exists: this one is used until the new one is ready, so nothing is lost if it was
alive. As long as a handshake is in progress, the call does nothing. Nebula gives up after about 7
seconds with default settings, and does not tell. So the node repeats the call every 0.5 s until
there is a new tunnel or the old one answers. Nebula sends the first packet after 0.1 to 0.2 s, or
when the lighthouse answers, to all addresses that it knows for the peer and through the relays. It
sends it again after 0.1, 0.2, 0.3 s and so on, each time with the addresses known by then. An old
entry in the cache of the lighthouse therefore only costs one of these steps.

### 18.4 The old tunnel

When two nodes have several tunnels to each other, Nebula lets one of them, the one with the lower
VPN address, go back to a tunnel in which something has arrived since its last check
(`shouldSwapPrimary`). That can be the dead one, if there was traffic in it just before the change.
Without a remedy, this interrupts the connection a second time, 0 to 5 seconds after the handshake
and until the next check, for up to 5 seconds. If the peer has the lower address, it does this,
also with an older version.

So the node closes the silent tunnel at both ends as soon as there is a new one. Nebula can go back
within milliseconds, so the node looks at all tunnels of the peer for this, not only at the one in
use (tried):

```go
// CloseTunnelThrough closes a tunnel whose own way no longer works, at both ends. The message goes
// the way of another tunnel to the same peer, direct or through its relays.
func (c *Control) CloseTunnelThrough(index, other uint32)
```

The message is Nebula's own one for the end of a tunnel, which all versions understand. It is
encrypted for the old tunnel. Nebula's functions for this, such as `CloseTunnel`, know only the
tunnel in use and only its own address, so the patch adds this one. Packets on their way are not at
risk, because nothing has arrived through this tunnel. If something does after all before the new
one is ready, it was only slow and is not closed. A tunnel that gets a handshake because it is
relayed is not closed either.

**If the message is lost,** the old tunnel remains at the peer, which can then go back to it once.
The node notices the silence and begins a second handshake.

Both ends may send through different tunnels that both work. The node therefore listens to all
tunnels of a peer that were in use since the change. Nebula keeps at most 5 for a peer.

**Roaming.** A peer that gets a valid packet from a new address sends there from then on
(`handleHostRoaming`). This is why a tunnel survives a change if the peer's own address still
works, and why the lighthouses follow. The peer does not return to the address before for 2
seconds. This does not matter here, because a new tunnel begins without a history.

### 18.5 Order, concurrency, calls without a reason

1. `RebindUDPServer`: the lighthouses get the new addresses, and with the first packet in each
   tunnel Nebula asks them for the peer.
2. Names and updates (sections 15.9 and 17.9). They talk only to lighthouses. Nothing changes for
   them.
3. The tunnels are noted, those in use are tested, and a goroutine starts unless it runs already.

The goroutine ends when nothing is left to watch, and with the node. **Without a call there is no
goroutine, and nothing is done.** With tunnels that nobody uses it stays, and looks at them once a
second.

One mutex protects the list. It is held while Nebula's functions are called, which take its locks
for a moment, and wait at most for the end of the node. So `bok_rebind` does not hold up its
caller. Any number of threads may call, also during a stop, a reload and a new start.

Handshakes in progress are never read from Nebula, because it does not protect them with a lock (A
12). It asks for a new one instead, which does nothing if there is one.

- **No change, or the old way still works.** The first answer shows it. No handshake, except one
  for each relayed tunnel in use. The call costs one message to each lighthouse, as before, and one
  test packet in each tunnel in use.
- **Two calls for one change,** for example because an IPv6 address arrives a moment later. The
  second one begins the watching anew. A tunnel that has moved meanwhile proves that it works, and
  nothing happens. A handshake in progress goes on. The attempt for a direct way is not repeated
  within 3 seconds.
- **Many calls** cannot cause more than one handshake at a time for a peer.
- **The first call comes before the network is ready.** Nebula repeats the packets of its
  handshake, at most one second apart. If it gives up just then, the next handshake begins at most
  0.5 s later.
- **No network, short.** Handshakes follow each other as long as the old tunnel exists. Then Nebula
  deletes it, and the next packet begins a new handshake, as in 1.3.0.
- **No network, longer.** All tunnels have ended, so there is nothing to watch. A new connection
  begins as in 1.3.0. If Nebula has begun a handshake just before the network came back, this can
  take up to 7 seconds, until it gives up. See section 18.9.
- **More than 0.5 s for an answer:** one or two unnecessary handshakes, without an interruption.

### 18.6 Messages

One, with `subsystem=bok` as all messages of Bok:

| Level | Message | Fields |
|---|---|---|
| info | `The network has changed, beginning a new handshake` | `vpnAddr`, `reason` from section 18.3 |

There are no errors for the caller. `bok_rebind` returns nothing, as before.

### 18.7 Required tests

Without a network, with a clock of the test:

- Each row of the table in section 18.3, and that the other tunnels get nothing. The silent tunnel
  is closed, one that was only slow is not. The peer and the own node go back to an old tunnel.
  Different tunnels in both directions.
- A tunnel in use, one that is not, and one that is used after an hour. Each limit. 100 peers at
  once, 50 calls in 5 seconds, a second call before and after the handshake, no peer that answers,
  a tunnel that ends.
- Arrivals: each kind of packet, direct and relayed, and that dropped ones do not count. No
  allocation. Changing the list while packets arrive, with the race detector.
- Real nodes: calls without a change, a stop while tunnels are watched, and the two functions of
  the patch.

In isolated networks, with the phone's address higher and lower than that of the peer, each
observed for 65 seconds after the change, because Nebula's timers need up to 20:

- Leaving the LAN with a direct way outside, with a relay only, and with both, also with peers,
  lighthouses and relays that have older versions, and a peer that sends while the phone only
  answers. Coming back from the public address of a router that does not allow this from inside.
  First reply after at most 3 seconds, and no later gap above 1 second.
- The old way still works, and calls without a change: at most one ping lost.
- Ten calls within a second: at most 3 handshakes for each peer in use, none for the others. Calls
  without a network that comes back after 4 and 8 seconds, and two calls about one change. Eight
  changes in a minute.
- Calls during start, stop and reload from several threads.

### 18.8 Experiments

Done on Linux amd64 with the library in isolated networks (`test/net/lib/home.py`): a phone, a
computer at home, two lighthouses that are also relays, two routers with address translation. One
ping every 0.2 s, each run observed for 40 s after the change, half of the runs with a higher and
half with a lower address of the phone. 4 runs with 1.3.0 and 6 with the new version for each row.
*Simple* is a handshake for each tunnel at once, without listening and without closing anything, 4
runs.

| Change | 1.3.0 | Simple | New |
|---|---|---|---|
| Leaves the LAN, relay and direct way outside | 16.3 to 21.1 s | up to 4.3 s, later, and stays at the relay | 0.8 s, then direct |
| Leaves, only a direct way | 18.9 to 22.1 s | 1.7 s, later again up to 4.4 s | 1.4 to 1.7 s |
| Leaves, only a relay | 16.3 to 19.0 s | up to 2.3 s, later | 0.8 s |
| Comes home from the public address | 16.4 to 19.4 s | up to 5.2 s, later | 0.8 s |
| Comes home from a relay | no pause, stays at the relay | no pause, LAN | no pause, LAN |
| Moves, the old way still works | no pause | up to 2.7 s | no pause, no handshake |
| Call without a change, direct tunnel | no pause | no pause, 1 to 3 handshakes | no pause, no handshake |
| The same with a relayed tunnel | no pause | no pause, 1 handshake | no pause, 1 handshake |
| Call one second after the change | 17.1 to 19.8 s | 1.2 s, later again up to 2.7 s | 1.6 to 1.9 s |
| Two calls, one second apart | 18.0 to 18.9 s | up to 2.3 s, later | 0.6 to 0.8 s |
| Ten calls | 16.3 to 20.2 s | no pause, 10 handshakes | 1.2 s, 1 handshake |
| No network for 8 s, from its return, with and without a second call | 8.1 to 13.2 s | | 0.1 to 0.5 s |

The pause is the longest time between two replies. *Later* means a second pause, 0 to 5 s after the
change. There was none with the new version. It needed 1 handshake, or 2 if the relay was faster or
the only way. With one ping a second, the pause was at most 2.1 s, which is one lost ping, instead
of 17 to 22 s.

The independent network tests (section 18.7) ran three times, also with computers, lighthouses and
relays of 1.0.0, 1.1.0 and 1.2.0. All passed except for one case that is not covered (section 18.9):
after 30 s without a network, the first reply came 0.5 to 5.5 s after its return.

Receiving a data packet of 1300 bytes takes 35 ns, and 38 ns while tunnels are watched, without an
allocation. Not tried: a real phone, loss of packets, answers that take longer than 0.5 s.

### 18.9 Left out

| Left out | Reason |
|---|---|
| A handshake for every tunnel, without looking whether it works | tried, see above. It interrupts tunnels that worked, and ten calls led to ten handshakes |
| Only listening, without closing the old tunnel | tried. No change of the patch, but the connection paused a second time for 0.8 s, with one packet a second for 3 s |
| Noting regularly when each tunnel was used last | tried, every 25 seconds. Finds tunnels in use more reliably, but needs a goroutine that always runs |
| Help after a longer time without a network, when all tunnels have ended | tried: a handshake with each lighthouse, and questions for the peers that were in use. 0.3 to 1.7 s instead of up to 7 s, for about 100 lines more |
| Giving the old tunnel the new address with a test packet instead of closing it | the peer follows only direct packets, so this does not help with a relay |
| Shorter `timers.connection_alive_interval` | more packets all the time, on every node, and still seconds |
| Comparing the own address on the phone | two Wi-Fi networks can give it the same one, and the app knows the change anyway |

## 19. Changes of the network on Linux

Since version 1.4.0, the program notices changes itself and then does what the app does with
`bok_rebind` (section 18), switched on by default. Nebula 1.12.0 notices changes only on macOS.
Nothing else depends on this section. It consists of `internal/node/netwatch*.go`, the option
`bok.watch_network` and a few lines in `node.go`.

### 19.1 The option

`bok.watch_network` is `true` or `false`, default `true`. Another type is the error `must be true
or false`. A reload applies it. With `false` the program behaves as 1.3.0. Versions up to 1.3.0
refuse an unknown option in the section and do not start, so it may be set only on nodes with
1.4.0. `bok invite -settings` therefore does not copy it.

| Who | Behaviour |
|---|---|
| program on Linux | watches |
| a lighthouse | does not, whatever the option says. It waits for the others, which have its address in their configuration |
| program on other systems | does not. On macOS, Nebula sets up its socket again, as before |
| library | checks the option, without an effect. The app calls `bok_rebind` |

### 19.2 What counts as a change

A message of the system is only an occasion to look. The node reads the messages of the kernel
(netlink) about addresses, routes and rules for IPv4 and IPv6. When there was none for 0.5 s, or
after 2 s, it asks the kernel for each node with a direct tunnel from which own address it would
send there. It does this by connecting a UDP socket, which sends nothing. With `listen.so_mark` the
socket gets the same mark. The network has changed if

- the own address for at least one of these nodes is another one than before, or
- there was no way to it at the last look, and there is one now, or
- the own address was removed since the last look, even if it is back. Two networks can give a
  computer the same address.

Then the node does what `bok_rebind` does, for all its tunnels. As long as there is no way at all,
it only waits. The interface and the next router are not compared. They change without an effect
more often than the address stays the same in another network, and for that there is the third
case.

So containers, bridges, other VPNs, additional addresses, routes to other places, Bok's own
interface and a DHCP renewal with the same address lead to nothing. Should a server really get
another way, for example through a second line, this leads to handshakes only for tunnels that are
silent, and for relayed ones in use.

New tunnels are noted every 10 seconds, and every second as long as there is none. If the way to
only such a new one changes, this is not noticed. If all ways change, as on a notebook, the way to
a lighthouse is enough.

### 19.3 Work, errors, messages

While it watches, the node has one netlink socket and two goroutines. On a router whose routes
change all the time, there is one look in two seconds. A look costs four system calls for each
address. If the buffer overflows, the node looks as well, and logs it once.

Without netlink, for example forbidden by a sandbox, the node logs one warning and works as 1.3.0.
`bok.service` allows it already.

**Sleep.** There is nothing special for it. The programs that manage the network set up the
connection again afterwards, which leads to messages. If the network is the same, the tunnels still
work or Nebula repairs them as before. Not tried with a real notebook.

With `subsystem=bok`:

| Level | Message | Fields |
|---|---|---|
| info | `The network of this computer has changed` | |
| warn | `Changes of the network are not noticed` | `error`. At the start, or in the reload that switches it on |
| warn | `Changes of the network are not noticed any more` | `error`. Once |
| warn | `The system sends more messages about the network than can be read, some are lost` | once |

### 19.4 Required tests

- Without a network, with a clock of the test: containers, the same address again, another one, the
  same one after it was removed, no network, a stream of messages, switching on and off, a failure
  at the start and later, lost messages. Damaged messages must not panic.
- The option with each type, in the library, in `bok invite -settings` and in a reload.
- In isolated networks: a notebook leaves and comes home, with and without seconds without a
  network, and changes between cable and Wi-Fi. First reply at most 5 seconds after the network can
  be used.
- Servers with tunnels in use, on which bridges, addresses, routes and rules come and go: no
  handshake and no message. `watch_network: false`. Netlink forbidden.

### 19.5 Experiments

Done on Linux amd64 with the program in the same networks as in section 18.8, one ping every 0.2 s.
The notebook loses its address and gets another one 0.3 s later. 6 runs for each row and version:

| Change | `bok` 1.3.0 | New |
|---|---|---|
| Leaves the LAN, only a direct way outside | 17.3 to 23.9 s | 2.1 to 2.3 s |
| Leaves, only a relay | 16.2 to 22.5 s | 1.6 s |
| Comes home from the public address | 16.7 to 21.6 s | 1.5 to 1.7 s |
| Comes home from a relay | no pause, stays at the relay | no pause, LAN |

On a computer with a tunnel in use, 20 bridges with interfaces, addresses for IPv4 and IPv6, routes
and rules came and went, together with additional addresses on its real interface and renewals of
its own address and route, in 3 runs: no message, no handshake, no lost ping. The independent tests
do the same on a lighthouse and two other nodes, also as a fast stream, with the same result in 3
runs.

With the restrictions of `bok.service` for system calls and address families, the watching works.
Without `AF_NETLINK` the warning appears once and the node runs. Not tried: a real notebook, sleep,
NetworkManager, a router with a full routing table.
