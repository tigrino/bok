# Bok architecture

Author: Albert 'Tigr' Zenkoff
Status: Draft, under review. Only the decisions in section 11 are settled
Date: 2026-12-29

This document reports how Nebula behaves on the wire, what follows from that for
Bok, and the design. It builds on [REQUIREMENTS.md](REQUIREMENTS.md).
Where the two differ, section 9 lists the change and the reason.

Nebula facts come from the source code: release v1.12.0 and master at commit
`928dc0c` (45 commits later). Packet sizes marked "measured" come from Nebula's
own end-to-end test harness with short test certificates. Statements marked
"expected" are design reasoning that still has to be proven by a test.

## 1. Summary

- Wrapping `udp.Conn` is feasible. Every datagram Nebula sends or receives
  passes through that interface, and it is created in one place.
- The simple form of the idea, masking the 16-byte header and encrypting
  handshakes, leaks. Relay packets carry the inner header in cleartext, and a
  relayed handshake is cleartext in full, certificate included.
- Two wire formats cover everything: a zero-growth *masked* format for tunnel
  data (only the header is encrypted) and a padded, authenticated *sealed* format for all other packets.
- The AmneziaWG 2.0 target is outdated. Version 2.0 does not protect WireGuard's
  index and counter. Header protection arrived in 3.0 (July 2026). The design
  below is closer to 3.0 than to 2.0.
- Looking random defeats signature matching. It does not get through networks
  that drop unknown UDP or admit only known protocols. Bok stays on UDP for now,
  so those networks are out of reach until a TCP/TLS carrier exists.
- Nebula is used as an unmodified, pinned Go module. A patch of two changed lines
  and one small added file gives Bok access to the socket.

## 2. What Nebula puts on the wire

Each packet starts with a 16-byte cleartext header: version and type (1 byte),
subtype (1), reserved (2, always zero), remote index (4), counter (8).

| Packet | Cleartext | UDP payload size | AEAD tag at the end |
|---|---|---|---|
| Message (tunnel data) | header | inner IP packet + 32, max 1332 at default MTU | yes |
| Message, relayed | outer and inner headers | direct size + 32, max 1364 | yes |
| Handshake 1 (IX) | everything, including the certificate | 233-255 measured | no |
| Handshake 2 (IX) | header, ephemeral key | 257-293 measured | yes |
| Handshake, relayed | the whole inner handshake as sent | direct size + 32 (269-307 measured) | yes (relay tag) |
| Lighthouse | header | 36-59 measured, grows with addresses | yes |
| Test request, reply | header | exactly 32 | yes |
| CloseTunnel | header | exactly 32 | yes |
| Control (relay setup) | header | 50-66 measured | yes |
| recv_error | everything | exactly 16 | no |
| Punch, keepalive | everything | exactly 1 (`0x00` or `0x01`) | no |

Certificate sizes differ slightly between the tests, hence the small mismatch
between direct and relayed figures. Certificates with many groups or networks make handshakes larger. Nebula does
not limit the size of an IX handshake.

Properties that matter for the design:

1. **Handshake 1 has a constant header**, `10 00 00 00 00 00 00 00` followed by
   counter 1. It is the easiest Nebula signature there is.
2. **Handshakes are resent byte for byte**, up to 10 times over about 5.5
   seconds, to every known address of the peer.
3. **Relays authenticate the inner packet but do not encrypt it.** The bytes
   after the outer header are the inner packet unchanged, on both legs.
4. **Nebula answers strangers.** With default settings, a 16-byte tunnel packet
   header with an unknown index gets a 16-byte `recv_error` reply.
5. **Handshake 1 can be replayed.** A captured copy sent from another address
   can draw a handshake reply, which confirms the protocol to a prober.
6. **Some timing is fixed**: lighthouse updates every 10 s, tunnel checks every
   5 s, one-byte keepalives when enabled.
7. The example configuration uses port 4242. Lighthouses need a fixed port, so
   4242 is probably common in practice.

### Changes on Nebula master

Nebula master adds hybrid post-quantum handshakes, not yet released. They are
sent as fragments of up to 1200 bytes, 1232 when relayed, which exactly fills
the IPv6 minimum MTU. Any growth breaks that limit. When Bok moves to a release
containing them, the fragment size constant must shrink by the sealed-format
overhead (52 bytes).

## 3. What obfuscation can achieve

| Filter behaviour | Does looking random help? |
|---|---|
| Matches known protocol signatures | Yes |
| Probes the endpoint with crafted or replayed packets | Yes, if Bok stays silent |
| Drops unidentified UDP | No |
| Admits only known protocols | No |
| Scores addresses by traffic volume and pattern | No |

Evidence, with its limits:

- **China.** The published detector for fully encrypted traffic applies to TCP
  only [1]. Published UDP work describes QUIC filtering by server name [2]. We
  found no measurement of random-looking UDP being blocked by content.
- **Russia.** QUIC version 1 Initial packets are decrypted and filtered by
  server name on nearly all ports [3]. For unidentified UDP we found reports,
  not controlled measurements: an Amnezia developer says 2.0 signatures have
  been used for blocking since June 2026 [4], and the author of a tunnel with a
  similar header mask says its UDP mode works on a wired provider but is blocked
  on a large mobile operator, where real TLS works [5].
- **Iran.** During the June 2025 shutdown only DNS, HTTP and HTTPS were observed
  to pass [6].

Imitating QUIC is not an obvious improvement. A QUIC Initial packet invites the
server-name inspection described above, and none of the sources shows that
imitation is sufficient.

So: build the random-looking format first, keep the packet format code separate
from the socket wrapper, and leave a TCP/TLS carrier for later.

## 4. Design

### 4.1 Placement

```
 Nebula core (handshake, routing, firewall, relay)     unchanged
        |  WriteTo / WriteBatch          ^  ListenOut callback
        v                                |
 bok.Conn     classify, mask or seal     |  unmask or open, drop the rest
        |                                |
        v                                |
 udp.Conn     platform socket code                     unchanged
```

`nebula.Main` creates one socket per routine. Bok wraps each one immediately
after creation, before anything else receives it. With Bok disabled, the
original object is returned and no Bok code runs in the packet path. How Bok gets
at the socket is described in section 6.

On a relay node, the wrapper removes the disguise before Nebula sees the packet
and applies a new one when Nebula forwards it. No relay code changes.

### 4.2 Choosing the format

The sender sees Nebula's plaintext header, so classification is exact:

- Tunnel data is **masked**: a header starting with `11 00 00 00`, or a relay
  header `11 01 00 00` followed by an inner header `11 00 00 00`.
- Everything else, including any relayed packet that contains a handshake, test
  or other control packet: **sealed**.

Control packets are rare and small, so sealing them costs little and removes the
fixed 32-byte test, 16-byte error and 1-byte punch sizes.

### 4.3 Masked format

The size does not change.

```
 bytes  0..15 = AES-256-Encrypt(K_outer, bytes  0..15)
 bytes 16..31 = AES-256-Encrypt(K_inner, bytes 16..31)     relayed packets only
```

One AES block covers exactly one Nebula header. Encrypting it directly is safe
here because the input does not repeat: within a tunnel the counter increases
with every packet, and different tunnels have different random indexes. In the
rare case that two tunnels share an index, an observer sees equal 16-byte
prefixes in two flows and learns nothing about the key or the content. The inner
header is the same on both legs of a relay, but so is the ciphertext after it.

The receiver accepts a packet only if the decrypted type, subtype and reserved
bytes match one of the two patterns in 4.2. A random datagram passes with
probability 2^-31 per receiving key. Changing any bit of a captured header
scrambles the whole header, so it cannot be edited into another valid one.

Handshakes must never use this format. Their header is constant and would
produce the same 16 bytes every time.

### 4.4 Sealed format

```
 nonce (24, random) | XChaCha20-Poly1305( K_seal,
        kind (1) | reserved (1) | length (2) | unix time (4) | destination (4)
        | Nebula packet | random padding ) | tag (16)
```

- The overhead is 52 bytes plus padding.
- `destination` is a truncated hash of the IP address the datagram is sent to
  (section 4.6).
- Each transmission gets a new nonce and new padding, so repeated handshakes to
  several addresses are unrelated on the wire.
- `kind` is *packet* or *decoy*. Punches and junk packets are decoys. The
  receiver can tell them from foreign traffic, which keeps the counters
  meaningful, while an observer cannot.
- Padding never pushes the datagram above a configurable limit, 1232 bytes by
  default (IPv6 minimum MTU). A packet already above the limit goes unpadded.

### 4.5 Receiving

1. Shorter than 32 bytes: drop.
2. Decrypt the first block into scratch space. If the pattern matches, write it
   back and pass the packet to Nebula. A relayed packet must also be at least 64
   bytes long and have a valid inner pattern.
3. Otherwise open it as sealed. Check time, destination and nonce, drop decoys,
   pass packets to Nebula.
4. Anything else is counted and dropped silently.

### 4.6 Replay and probing

A stranger without the key cannot create a packet that Bok accepts, apart from
the 2^-31 case. The remaining risk is an observer who replays captured packets.

**Masked packets** never cause a reply. Nebula's replay window and authentication
reject copies silently while the tunnel exists. After the tunnel is gone, a copy
makes Nebula produce a `recv_error`, which Bok holds back by this rule:

> A `recv_error` is sent only in response to a fresh sealed packet, to the same
> address, with the same index, once, within one second.

Nebula tests a silent tunnel with a packet that Bok seals, so recovery after an
unclean restart still works. By reading the timers, the peer recovers about 6 to
11 seconds after the last received packet, against 16 to 22 seconds with
`send_recv_error: never`. Nebula sends only one such test. If the restarted node
is not back by then, recovery takes the longer time. All of this is expected
behaviour and needs a test.

**Sealed packets** are protected by three checks:

- *Time.* The default tolerance is 60 seconds either way. Nodes with a worse
  clock cannot connect. This gets its own counter and a rate-limited log line,
  because it would be hard to diagnose.
- *Nonce cache.* A nonce is remembered until its timestamp leaves the tolerance.
  Only authenticated, non-decoy packets enter, so strangers cannot fill it. It
  has a fixed maximum size and evicts the entry closest to expiry.
- *Destination.* Nebula sends handshakes to every known address of a peer, and a
  handshake does not name its recipient. A captured copy could therefore be
  replayed to another node, or to the same node at another address, and would be
  answered. A node that knows its public address, from its interfaces or from the
  configuration, rejects a packet from a public source that names a different
  destination.

The nonce cache and the `recv_error` state are shared by all routines, because a
packet may arrive on any socket while the error always leaves through the first.

Remaining gaps are listed in section 12.

### 4.7 Junk and punches

- Before handshake 1 is sent to an address with no recent traffic, send a random
  number of decoys of random size. Retries within the same burst add no more junk.
- Each punch or keepalive becomes one decoy of random size.
- The table of recently used addresses has a fixed maximum size.

### 4.8 Keys

- One 256-bit network key. HKDF-SHA256 derives `K_outer`, `K_inner` and `K_seal`
  with separate labels.
- The configuration accepts one sending key and additional receiving keys.
  Rotation without an outage takes three passes: add the new key for receiving
  everywhere, switch sending, remove the old key. The keys can be reloaded with
  Nebula's normal configuration reload.
- Every member knows the key. A former member or a seized device can recognise
  and unmask the network's traffic until the key is rotated. Revoking the Nebula
  certificate does not change that.

### 4.9 Configuration

```yaml
bok:
  enabled: true
  key_file: /etc/nebula/bok.key     # or key: <base64, 32 bytes>
  accept_keys: []                   # additional receiving keys
  max_datagram: 1232                # padding limit for sealed packets
  padding: {min: 0, max: 512}
  junk: {count_min: 2, count_max: 5, size_min: 64, size_max: 512}
  clock_tolerance: 60s
  public_addrs: []                  # needed behind 1:1 NAT, e.g. cloud hosts
```

The padding and junk defaults are starting points to be tuned from captures.

Keys, padding and junk settings can be reloaded. Key files are read again on every
reload, even if the path is unchanged. Changing `enabled` requires a restart. The
configuration is parsed once for all sockets, before Nebula is started, so that
`bok -test` reports errors in it.

Bok fails closed. It refuses to start if the `bok` section is missing or broken:
an invalid key, an unknown option or a value out of range. An invalid reload is
reported as failed and keeps the old settings. Plain operation requires an
explicit `enabled: false`, so that a typing error cannot put
recognisable Nebula traffic on a monitored network.

### 4.10 MTU

Data packets do not grow, so Nebula's default `tun.mtu` of 1300 stays valid
wherever it works today. The largest relayed packet is 1364 bytes, which with
IPv6 and UDP headers exceeds a 1400-byte path. This is existing Nebula behaviour.
The documentation should recommend a lower `tun.mtu` for such paths.

## 5. Implementation notes

**Buffers.** Masked packets are changed in place, since Nebula does not read them
again after sending. Sealed packets must be built in a separate buffer, because
Nebula resends the same handshake memory. Data slices have no spare capacity, so nothing
may be appended to them. The same applies to relayed handshakes that a relay
forwards through `WriteBatch`: they grow and need their own buffer.

On receive, sealed packets are opened into a buffer that belongs to the reader and
is reused only after `flush`, because Nebula forwards relayed packets from the
receive buffer at that point. Opening in place is not an option with several
keys: a failed attempt destroys the ciphertext (confirmed by a test).

**Batching.** Linux groups packets by destination and equal size and never looks
at the content, so masking preserves `sendmmsg` and GSO batching. The return
value of `WriteBatch` must count Nebula's packets only, never decoys. The
`flush` callback must always be forwarded, even if a whole batch was dropped.

**Concurrency.** `WriteTo` on the first socket is called from many goroutines,
and `WriteBatch` from at least two. Masking on send needs no scratch space.
Buffers for sealed packets come from a pool. Local arrays passed through Go's
`cipher.Block` interface escape to the heap and must be avoided in the data path.

**Cost**, measured with Go 1.27.5 on a recent x86-64 laptop processor:

| Operation | Time |
|---|---|
| Encrypt one header in place (send) | 19 ns, no allocation |
| Decrypt and check one header (receive) | 6 ns, no allocation |
| AES-256-GCM on 1400 bytes, for comparison | 360 ns |
| Seal a 600-byte packet | 530 ns |
| Reject a foreign packet as sealed, 64 / 1232 bytes, per key | 250 / 690 ns |

These are isolated operations. The 5% throughput target must be checked end to
end, and on ARM hardware without AES instructions as well.

## 6. Nebula as a module

Nebula is a normal dependency in `go.mod`, pinned to v1.12.0. `go.sum` verifies
that the upstream source is unmodified. `cmd/bok` loads the configuration, checks
the `bok` section and calls `nebula.Main`, as Nebula's own command does.

One thing is missing upstream. `nebula.Main` accepts a factory for the tun device
but creates the UDP sockets itself, and the types needed to assemble a node
without it are not exported. Bok therefore carries one patch:

| File | Change |
|---|---|
| `main.go` | One added line: pass each new socket through `udp.WrapListener` |
| `interface.go` | One changed line: give the statistics code the unwrapped sockets |
| `udp/wrap.go` | New file with the `WrapListener` hook and `Unwrap` |

The second change is mandatory on Linux. `NewUDPStatsEmitter` contains an unchecked
type assertion to the concrete socket type and panics at startup if it receives a
wrapper.

**Build.** `go mod vendor` copies the dependencies to `vendor/`, the patch is
applied there, and `go build` uses that copy. A makefile runs the three steps.
`vendor/` is generated and not committed.

- Without the patch the build fails, because the hook does not exist. A binary
  without the disguise cannot be built by accident.
- For the same reason `go install` from the module path does not work. Users need
  the makefile or a release binary.
- Go's `-overlay` option cannot replace the patch step: it does not accept files
  in the module cache.
- An upgrade means changing the version and rebuilding. If upstream has changed
  the patched lines, the patch step fails visibly.

**Verified with a throwaway prototype** that inverted bits in every packet: the
patched build works, two wrapped nodes complete a handshake over the loopback
interface, a wrapped and a plain node do not, and shutdown is clean. It
cross-compiles for Windows, macOS and FreeBSD. The patch also applies to Nebula
master at `928dc0c`.

**Consequences for `cmd/bok`:**

- In test mode Nebula v1.12.0 prints the complete configuration. Bok replaces its
  own section with a placeholder before calling `nebula.Main`, so keys are not
  printed. This needs no patch.
- `nebula ctl`, the client for a running node, is in an internal package that Bok
  cannot import. The interface it uses is public, so `bok ctl` needs a small
  implementation of its own.
- Certificates are made with `nebula-cert`, built unchanged from the same module.
- The Linux socket has a `Shutdown` method that Nebula finds by type assertion.
  The wrapper must expose it exactly when the wrapped socket does, or shutdown
  becomes unsafe (method hidden) or stalls (method faked).

The patch would become unnecessary if upstream accepted a socket factory next to
the existing device factory. That is a general feature for programs embedding
Nebula, unlike obfuscation itself, which a collaborator has described as unlikely
to be built into the protocol [7].

## 7. Repository layout

```
cmd/bok/              the bok program, including "bok keygen"
internal/codec/       wire formats, keys
internal/transport/   socket wrapper, replay cache, decoys, configuration
patches/              the Nebula patch
test/                 network tests with real binaries
doc/                  documentation
Makefile              vendor, patch, build, test
```

Bok is published under the MIT licence. Nebula and the other dependencies are not
part of the repository, but binaries contain them, so each binary release must
include their licence notices.

## 8. Alternatives considered

- **Fork of Nebula.** Works, but carries the whole upstream history and source for
  a patch of a few lines, and every upgrade is a merge.
- **Replacing the sockets at run time** through reflection, without a patch.
  Nebula's goroutines already use them at that point, and a renamed field could
  silently disable the disguise.
- **Separate proxy beside an unmodified Nebula.** Works for point-to-point
  WireGuard. Nebula peers discover, punch and roam between addresses, so a proxy
  would have to preserve every peer address in both directions.
- **Packet rewriting in the Linux kernel (eBPF, nfqueue).** Preserves addresses,
  but only on Linux, and growing packets there is awkward.
- **Encrypting whole data packets again.** Simpler to reason about, but costs at
  least the nonce and tag in every packet, plus a second encryption pass.
- **XOR mask from a ciphertext sample**, as in QUIC (RFC 9001, section 5.4) and in
  the current requirements. An observer can flip chosen header bits in a captured
  packet, for example to change the index. It also depends on every masked packet
  ending in a random tag. Direct block encryption has neither problem at a
  similar cost. swgp-go uses it for WireGuard [8], and its handshake envelope with
  timestamp and nonce cache is the model for section 4.4.

## 9. Changes to the requirements

| Section | Original text | Now |
|---|---|---|
| 3.1 | AmneziaWG 2.0 level | Header protection as in 3.0, without its per-packet cost |
| 3.1 | Indistinguishable from random UDP | Same, for content only. Sizes and timing remain visible |
| 3.3 | Padding of all content deferred | Control packets are padded now, tunnel data stays deferred |
| 3.2 | 500-800 lines of Go | Probably more, to be re-estimated after phase 2 |
| 5.3, 6.1 | XOR keystream derived from the ciphertext | Direct AES encryption of the header block |
| 5.2, 8.2 | Rotation needs a restart of all nodes | Rolling rotation with several receiving keys |
| 5.4, 6.6 | Mask the inner relay header | Also seal relayed handshakes and control packets |
| 6.2 | Encrypt and pad handshakes, up to 1400 bytes | Add authentication, time, destination and replay checks, limit 1232 |
| 6.3 | Punches of 32-256 random bytes, recognised by failure to unmask | Authenticated decoys, at least 52 bytes |
| 6.4 | S1/S2 described as junk parameters | S1/S2 are handshake padding sizes, Jc is the junk count |
| 6.5 | `send_recv_error: never`, no wrapper work | Sealed, and sent only in response to a fresh sealed packet |
| 7 | Missing section means passthrough | Missing or broken section stops startup |
| 7 | Flat option names | Grouped options, plus key file, receiving keys, clock tolerance, public addresses |
| 8.1 | `bok keygen` or `nebula keygen --bok` | `bok keygen` |
| 11 | Bok is a fork of Nebula | Nebula is a pinned module with a small patch (section 6) |
| 11 | Any licence for Bok's own code | MIT |

## 10. Phases

1. **Baseline.** Module, patch, makefile, continuous integration, the `bok` program
   with a wrapper that passes packets through. Nebula's own tests pass on a
   patched copy of its source.
2. **Codec.** Keys, masked and sealed formats, unit and fuzz tests. No network
   code.
3. **Integration.** Replay cache, decoys, `recv_error` rule, configuration,
   reload, counters, key generation.
4. **Verification.** Real nodes in network namespaces: direct, relayed, roaming,
   unclean restart, key rotation, plain Nebula against Bok. Replay of every packet
   type from a third address, to the same and to another node. Captures are checked for headers, repeated bytes and fixed sizes.
   Throughput is compared with plain Nebula.
5. **Field test** in the target networks. The results decide when a TCP/TLS
   carrier is needed.

Nebula's in-memory test network parses packet headers in transit, so it can only
run with Bok disabled. Tests with Bok enabled need a fake `udp.Conn` or real
sockets.

## 11. Decisions

Taken on 2026-12-29:

1. **Carrier.** UDP only for now. TCP/TLS comes later, so networks that drop
   unknown UDP are not supported in this phase.
2. **Nebula as a module** instead of a fork, with the patch from section 6.
3. **Strict configuration.** Bok refuses to start if the `bok` section is missing
   or broken.
4. **`recv_error`** follows the rule in section 4.6.
5. **Licence.** MIT.
6. **Binary name.** `bok`.

## 12. Remaining exposure

Accepted for this phase:

- sizes of tunnel data packets, and the total traffic volume
- Nebula's fixed timers: disguised packets still leave at regular intervals
- correlation of the two legs at a relay, where the inner ciphertext is identical
- recognition by anyone who holds the network key
- replay, within the clock tolerance, of a captured sealed packet to a node that
  has not seen it and does not know its public address, typically behind NAT
- the same replay to a node that has just restarted and lost its nonce cache, or
  whose clock was set back
- an active attacker on the path, who can hold back a packet and deliver it first
  from another address

Avoid port 4242 in Bok deployments.

## 13. Sources

1. GFW Report, USENIX Security 2023: <https://gfw.report/publications/usenixsecurity23/en/>
2. GFW Report, USENIX Security 2025: <https://gfw.report/publications/usenixsecurity25/data/paper/quic-sni.pdf>
3. FOCI 2026, QUIC filtering in Russia: <https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf>
4. Meduza interview, August 2026 (reported claim): <https://meduza.io/feature/2026/08/03/teoreticheski-oni-mogut-zablokirovat-lyuboy-servis-tselikom>
5. OSTP field report, October 2026 (reported claim): <https://github.com/net4people/bbs/issues/673>
6. Iran shutdown analysis, 2025: <https://arxiv.org/html/2507.14183v1>
7. Nebula issue 1745: <https://github.com/slackhq/nebula/issues/1745>
8. swgp-go: <https://github.com/database64128/swgp-go>
9. AmneziaWG: <https://github.com/amnezia-vpn/amneziawg-go>
10. RFC 9001: <https://www.rfc-editor.org/rfc/rfc9001.html>
11. Nebula: <https://github.com/slackhq/nebula>
