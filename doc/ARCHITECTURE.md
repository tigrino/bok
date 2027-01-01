# Bok architecture

Author: Albert 'Tigr' Zenkoff
Status: Reviewed, the decisions in section 11 are settled
Date: 2026-12-30

This document defines what Bok must achieve, reports how Nebula behaves on the wire,
and describes the design that follows. For a general introduction see the
[README](../README.md), for the implementation details [DESIGN.md](DESIGN.md).

Nebula facts come from the source code: release v1.12.0 (the newest release) and
master at commit `928dc0c`, 45 commits later. The design itself was tested with a
throwaway prototype. Section 10 says what was tested and what was not. Packet sizes
marked "measured" come from Nebula's own end-to-end test harness with short test
certificates.

## 1. Summary

- Wrapping `udp.Conn` is feasible. Every datagram Nebula sends or receives
  passes through that interface, and it is created in one place.
- The simple form of the idea, masking the 16-byte header and encrypting
  handshakes, leaks. Relay packets carry the inner header in cleartext, and a
  relayed handshake is cleartext in full, certificate included.
- Two wire formats cover everything: a zero-growth *masked* format for tunnel
  data, which encrypts only what is readable or repeated, and a padded, authenticated
  *sealed* format for all other packets.
- The nearest comparable protocol is AmneziaWG, an obfuscated WireGuard. Its version
  2.0 leaves index and counter readable. Header protection arrived in 3.0 (July 2026),
  at a cost of at least 12 bytes per packet [9]. Bok protects the header without growing
  data packets.
- Looking random defeats signature matching. It does not get through networks
  that drop unknown UDP or admit only known protocols. Bok stays on UDP for now,
  so those networks are out of reach until a TCP/TLS carrier exists.
- Nebula is used as a pinned Go module. A patch of a few lines and some small added
  files gives Bok access to the socket.
- The same code is also available as a library with a small C interface, made for an
  Android app (section 7.1).
- Phones join a network with a request and a signed, encrypted reply (section 7.2), or more
  quickly with an invitation that they scan (section 7.3). Neither needs a server.
- All nodes need clocks that agree within two minutes.

## 2. Goals and threat model

### 2.1 Problem

Nebula can be recognised by its packets: a fixed 16-byte header, a readable
certificate in the first handshake message, readable inner headers in relayed packets,
one-byte punch packets, fixed-size error replies and a predictable first packet.
National firewalls and company networks that look for known VPN protocols can block it
easily. Section 3 has the details.

### 2.2 Goals

1. An observer who examines the content of packets cannot tell Bok from random UDP
   data. Relayed packets look like direct ones.
2. Header structure, fixed packet sizes and the start of a session do not identify the
   protocol.
3. An endpoint does not reveal itself to probes that lack the *network key*, the secret
   that all nodes of a Bok network share for the disguise.
4. Nebula's cryptography, handshake, routing, firewall and relay logic stay unchanged.
   If the network key leaks, the disguise is lost but the encryption is not.
5. Data packets do not grow, which preserves the MTU and Linux packet batching.
6. Relays work.
7. Throughput of direct tunnels drops by less than 5% on a current processor.
8. The code is portable to all platforms Nebula supports, and small enough to audit.
   Codec, wrapper, configuration, the shared start and the program have about 2700 lines
   without comments. The library adds 1600, and enrolment and invitations 3300.
9. A mobile app can run a node inside its own process. Program and library share one
   implementation of start, reload and stop, so that both have the same disguise and the
   same checks.
10. A phone can join a network and renew its certificate without its private key leaving it,
    and without trust in the channel that carries the messages. Where this effort is not
    necessary, one scan is enough.

### 2.3 Adversary

The adversary

- sees all packets on some links and inspects headers, lengths and byte patterns in
  real time
- blocks what matches a known signature
- sends crafted, modified or replayed packets to endpoints, also with false source
  addresses, and watches for replies
- cannot break Nebula's encryption
- does not have the network key. Whoever gets it, for example from a seized device, can
  recognise the traffic but not decrypt it

On a phone, a second adversary matters: another app, a shared log file or a backup. The app
therefore stores all keys encrypted and passes them in memory. The library writes no files, opens
no listener except the VPN socket, and gives out no secrets in results and logs. The only
exceptions are the two functions that create keys and the three for enrolment and invitations
(sections 7.2 and 7.3). Whoever controls the process of the app or the system of the phone can
read the keys from memory, and nothing here prevents it.

During an enrolment, the adversary also controls the messenger or mail server. He can read,
hold back, replace and repeat all messages there. He does not control the telephone call or
the meeting in which the codes are compared, the phone, and the computer with the CA key.

### 2.4 Outside the scope

- **Traffic analysis**: timing, volume, sizes of data packets, and who talks to whom.
- **Networks that block all UDP**, or all UDP they do not recognise. Section 4 explains
  what this means in practice.
- **Compatibility with plain Nebula.** The disguise is not negotiated. Bok nodes and
  Nebula nodes cannot talk to each other, and a mixed network is two networks. The peer
  sees a handshake timeout, as with an unreachable node.
- **Post-quantum protection** belongs in Nebula's handshake, not in the disguise.
- **The app.** User interface, storage of secrets, the tun device and its routes belong to
  the app, which has its own repository. Bok provides the library and its C interface.
- **Hiding the enrolment.** Request, reply and the file of an invitation can be recognised as
  messages of Bok.
- **Identity of the user.** The administrator decides whom he believes on the telephone.
- **A list of the devices** and a decision what each of them gets. `bok invite` and `bok update` work
  with the certificates given out (sections 7.3, 7.7). Everything beyond belongs to the
  administrator.

### 2.5 Possible later work

- a TCP/TLS carrier for networks that drop unknown UDP
- padding of tunnel data, which needs changes on Nebula's send path or larger packets
- random variation of Nebula's timers
- traffic that imitates QUIC, if evidence shows that it helps
- a library for iOS and a Windows service
- enrolment for CAs with the curve P256 or with a key in a hardware module

A plugin interface for exchangeable disguises is not planned. One scheme that is
maintained and reviewed is better than an interface nobody audits.

## 3. What Nebula puts on the wire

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
between direct and relayed figures. Certificates with many groups or networks
make handshakes larger. Nebula does not limit the size of an IX handshake.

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

## 4. What obfuscation can achieve

| Filter behaviour | Does looking random help? |
|---|---|
| Matches known protocol signatures | Yes |
| Probes the endpoint with crafted or replayed packets | Yes, if Bok stays silent |
| Drops unidentified UDP | No |
| Admits only known protocols | No |
| Scores addresses by traffic volume and pattern | No |

Evidence, with its limits:

- **China.** The detector for fully encrypted traffic described in 2023 applied to
  TCP only. Random UDP payloads did not trigger it, but the authors warn that this
  could change [1]. Published UDP work describes QUIC filtering by server name [2].
- **Russia.** In March and April 2026, QUIC version 1 Initial packets were decrypted
  and filtered by server name on all destination ports at two of three vantage
  points, and on all but 22% of ports 1-1023 at the third [3]. For unidentified UDP
  we found reports, not controlled measurements. An unnamed Amnezia developer says
  AmneziaWG 2.0 signatures have been used for blocking since June 2026, and that
  traffic volume weighs heavily in the scoring [4]. The author of a tunnel with a
  similar header mask says its UDP mode works on a wired provider but is blocked on
  a large mobile operator, where real TLS works [5]. This is a single report, and
  other participants dispute the diagnosis.
  Flows to networks of foreign data centres are reported to freeze after 25 packets,
  for TCP and UDP, whatever they contain [12]. There the destination decides, and no
  disguise of the packets helps. By the same report, SSH and some names of websites are
  exceptions, so a TCP/TLS carrier alone is no remedy.
- **Iran.** In one study's tests during the June 2025 shutdown, only DNS, HTTP and
  HTTPS on their usual ports passed [6].

Imitating QUIC is not an obvious improvement. A QUIC Initial packet invites the
server-name inspection described above, and none of the sources shows that
imitation is sufficient.

So: build the random-looking format first, keep the packet format code separate
from the socket wrapper, and leave a TCP/TLS carrier for later.

## 5. Design

### 5.1 Placement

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
after creation, before anything else receives it. How Bok gets
at the socket is described in section 7.

On a relay node, the wrapper removes the disguise before Nebula sees the packet
and applies a new one when Nebula forwards it. No relay code changes.

### 5.2 Choosing the format

The sender sees Nebula's plaintext header, so classification is exact:

- Tunnel data is **masked**: a header starting with `11 00 00 00`, or a relay
  header `11 01 00 00` followed by an inner header `11 00 00 00`.
- Everything else, including any relayed packet that contains a handshake, test
  or other control packet: **sealed**.

Control packets are rare and small, so sealing them costs little and removes the
fixed 32-byte test, 16-byte error and 1-byte punch sizes.

### 5.3 Masked format

The size does not change.

```
 bytes 0..15  = AES-256-Encrypt(K_outer, bytes 0..15)

 relayed packets only:
 bytes 16..n  = bytes 16..n XOR AES-256-CTR(K_inner, initial counter block =
                first 12 bytes of the masked packet | 00 00 00 02)
```

**Header block.** One AES block covers exactly one Nebula header. Encrypting it
directly is safe here because the input does not repeat: within a tunnel the counter
increases with every packet, and different tunnels have different random indexes. In
the rare case that two tunnels share an index, an observer sees equal 16-byte
prefixes in two flows and learns nothing about the key or the content.

**Body of relayed packets.** A relay forwards the inner packet unchanged. Without
further treatment, bytes 16 up to the outer tag are identical on both legs, and an
observer at the relay can match them exactly. The outer header differs on each leg,
so the counter mode stream also differs, and it covers the inner header as well. If
two packets ever get the same stream, an observer learns the XOR of two inner
packets, whose content is still encrypted by Nebula.

**Checks.** The receiver accepts a packet only if the decrypted version, type,
subtype and reserved bytes match one of the two patterns in section 5.2. A random datagram
passes with probability 2^-32 per receiving key. Changing any bit of a captured
header scrambles the whole header, so it cannot be edited into another valid one.

The masked format does not authenticate the packet. A captured header followed by a
different body is passed on, and Nebula's own authentication rejects it.

Handshakes must never use this format. Their header is constant and would produce
the same 16 bytes every time.

### 5.4 Sealed format

```
 nonce (24, random) | XChaCha20-Poly1305( K_seal,
        kind (1) | reserved (1) | length (2) | unix time (4) | destination (4)
        | Nebula packet | random padding ) | tag (16)
```

- The overhead is 52 bytes plus padding.
- `length` is the size of the Nebula packet. The rest is padding, filled with zeros
  before encryption. `reserved` is zero and checked.
- `destination` is the first 4 bytes of SHA-256 over the 16-byte form of the IP
  address and the 2-byte port the datagram is sent to. IPv4 is mapped into IPv6, and
  an address in 64:ff9b::/96 (NAT64) counts as the IPv4 address it contains.
- Each transmission gets a new nonce and new padding, so repeated handshakes to
  several addresses are unrelated on the wire.
- `kind` is *packet* or *decoy*. Punches and junk packets are decoys. The
  receiver can tell them from foreign traffic, which keeps the counters
  meaningful, while an observer cannot.
- The datagram stays within a configurable limit, 1232 bytes by default (IPv6 minimum
  MTU). The padding length is drawn evenly from the room that is left, up to
  `padding_max`, so that no size stands out at the limit. A packet already above the
  limit goes unpadded.
- A receiver accepts any Nebula packet in this format, including tunnel data. A
  later version can therefore seal more packet types without a format change.

### 5.5 Receiving

1. Shorter than 32 bytes: drop.
2. For each receiving key, decrypt the first block into scratch space. If the
   pattern matches, write it back and pass the packet to Nebula. A relayed packet
   must also be at least 64 bytes long and have a valid inner pattern once its body
   is decrypted.
3. Shorter than 52 bytes: drop.
4. For each receiving key, try to open the packet as sealed. On success check the
   time, drop decoys, check destination and nonce, and pass the packet to Nebula.
5. Anything else is counted and dropped silently.

### 5.6 Replay and probing

A stranger without the key cannot create a sealed packet, and cannot create a masked
header except by the 2^-32 chance. The remaining risk is an observer who replays
captured packets.

**Masked packets.** Copies never cause a reply. While the tunnel exists, Nebula's
replay window and authentication reject them silently. After the tunnel is gone, a
copy makes Nebula produce a `recv_error`, which Bok holds back by this rule:

> A `recv_error` is sent only while Nebula is processing a sealed packet that passed
> all checks and was addressed to a globally routable entry in the node's
> `public_addrs`, and only to that packet's source address and index.

Nebula produces the error synchronously, inside the receive callback, so the rule
needs no timer: Bok notes address and index before calling Nebula and removes the
note afterwards.

The condition on the address is essential. Without it, an attacker can replay a packet
meant for node B to node C, receive C's error, and forward it to the sender with B's
address. The sender then closes its tunnel to B. In tests of earlier rules this
interrupted the tunnel for 7 to 16 seconds. Private addresses do not qualify, because
two nodes in different networks can have the same one. Not globally routable means every
range that the IANA special-purpose address registries mark that way, such as private,
shared (100.64.0.0/10), link-local and loopback addresses. For an entry in
64:ff9b::/96, the check applies to the IPv4 address it contains. A routable entry must
belong to one node only, so a floating address must not be listed on two nodes.

**Sealed packets** pass these checks:

- *Time.* The timestamp may differ from the local clock by 120 seconds either way.
- *Start.* During the first 120 seconds after start, packets stamped before the start,
  or in the same second, are rejected, because the nonce cache is still empty. The
  start time is calculated as the current time minus the monotonic uptime, so that a
  clock corrected after booting does no harm. A peer whose clock is behind is delayed
  by at most that difference.
- *Destination.* Nebula sends handshakes to every known address of a peer, and a
  handshake does not name its recipient. A captured copy could be replayed to
  another node, or to the same node at another address, and would be answered. A
  node with `public_addrs` configured rejects packets sent to any other address.
- *Nonce.* A nonce is remembered for 240 seconds, twice the tolerance, measured with
  the monotonic clock, so that a small clock step does not expire it early. Only
  authenticated, non-decoy packets enter, so strangers cannot fill the cache. It holds
  up to 2^20 entries (38 MB when full, measured) in 10-second groups and drops the
  oldest group when full, which makes its packets replayable again. Filling it takes
  about 4400 sealed packets per second. Besides handshakes and lighthouse traffic,
  Nebula sends one test per 1000 packets on some tunnels, so the load grows slowly
  with throughput.

**`public_addrs`** must list every address and port under which peers reach the node:
IPv4 and IPv6, private addresses used inside a LAN or cloud network, and forwarded
ports. NAT64 prefixes other than 64:ff9b::/96 need an entry with the translated
address. Private entries only permit reception. An entry without a port means the port
the socket was bound to at start, not a `listen.port` changed since then, because
Nebula applies that only after a restart. Peers that use an address missing from the
list cannot connect. This is counted and logged with the reason, but it is the most
likely configuration mistake. The list is therefore not guessed automatically. Bok
logs a warning at startup if a lighthouse or relay does not set it. Nodes behind NAT
normally leave it empty.

The nonce cache and the `recv_error` notes are shared by all routines, because a
packet may arrive on any socket while the error always leaves through the first.

**Clocks.** A node whose clock is off by more than the tolerance cannot connect.
Bok counts these packets, logs a rate-limited warning, and logs steps of the local
clock. A device that starts without a valid clock must get the time from outside the
VPN. Whoever controls a node's time source can cut it off, so authenticated time
(NTS) is recommended. The tolerance is a compromise: a shorter one leaves less room
for replay to other nodes, a longer one locks out fewer devices. It is a constant, to
keep one hard-to-judge option out of the configuration.

**Sleep.** The uptime in these checks must include the time a device sleeps. On Linux and
Android, Bok uses `CLOCK_BOOTTIME`. Go's own monotonic clock stops during sleep, with these
effects: every longer sleep would look like a changed clock, the calculated start would move
towards the present, so that the start check would refuse valid packets, and old nonces would
stay in memory for longer than needed. With `CLOCK_BOOTTIME`, the start stays where it was. Nonces
expire during sleep, which is safe, because the time stamps of their packets become invalid
at the same moment. Other systems keep Go's clock.

**Repeated starts.** A library can start many nodes in one process. Each start counts as the
start of a new node with an empty nonce cache. The start check protects it like a restarted
program, at the price described above for a peer whose clock is behind.

**Recovery time.** Interruption after a peer crashes and restarts within a second,
measured in at least three runs each:

| Restarted peer | Interruption |
|---|---|
| Plain Nebula, default settings | 1.3 s |
| Bok with a globally routable `public_addrs` entry | 7-11 s |
| Bok without | 17-20 s |

In the second case, recovery waits for Nebula's tunnel test, which is sealed. Nebula
sends only one. If the peer is still down at that moment, recovery takes the longer
time. A clean shutdown is not affected. If this proves too slow, the sender can seal
an occasional data packet when nothing comes back, without a format change.

Remaining gaps are listed in section 12.

### 5.7 Junk and punches

- Before handshake 1 is sent to an address that has had no handshake in the last 30
  seconds, send a random number of decoys of random size. Retries within the same
  burst add no more junk.
- Each punch or keepalive becomes one decoy. This is possible because a punch opens the
  NAT by its mere existence, whatever it contains. All decoys use the size range
  `junk.size_min` to `junk.size_max`.
- The table of recent handshake addresses holds at most 4096 entries. When it is
  full, the oldest entry is dropped, which at worst adds decoys.

### 5.8 Keys and format changes

A key is 32 random bytes, written as `bok1:` followed by base64. The key file holds
one key per line. The first is used for sending, all are accepted for receiving. Blank
lines and lines starting with `#` are ignored. No key, more than four keys, a repeated
key or any other text is an error. `bok keygen` prints a key line. HKDF-SHA256
without salt derives three keys from it, with these labels:

| Key | Label | Use |
|---|---|---|
| `K_outer` | `bok1 header` | first header block |
| `K_inner` | `bok1 relayed body` | body of relayed packets |
| `K_seal` | `bok1 sealed` | sealed packets |

**Rotation.** Rotation without an outage takes three passes over all nodes: add the
new key as the second line, move it to the first line, remove the old key. Each pass
is a normal configuration reload and must be complete before the next one starts. The
operator can check a pass as follows: `bok ctl bok-status` prints short fingerprints of the keys
a node has loaded, which is the only way to verify the first pass, since nothing uses
the new key yet. After the second pass, the number of packets received per key shows
which peers still send with the old one. These counters are named by fingerprint, not
by position. Silent nodes do not show up in them. A node that is offline during the
rotation is cut off after the third pass and needs the new key by another way. After a
compromise the old key remains usable for probing until the third pass.

**Format changes.** The prefix names the packet format, so the format is a property
of the key. A future incompatible format gets the prefix `bok2:` and its own labels.
Moving a network to it is a key rotation: install software that knows both formats
everywhere, then rotate to a `bok2:` key in the same three passes. Nothing is
negotiated, and no version number appears on the wire. Software that does not know
a prefix refuses to start.

**Exposure.** Every member knows the key. A former member or a seized device can
recognise and unmask the network's traffic until the key is rotated. Revoking the
Nebula certificate does not change that.

### 5.9 Configuration

```yaml
bok:
  key_file: /etc/bok/keys
  public_addrs: []                  # recommended for lighthouses and relays
  max_datagram: 1232
  padding_max: 512
  junk: {count_min: 2, count_max: 5, size_min: 64, size_max: 512}
  watch_network: true               # only Linux, section 7.9
```

| Option | Valid |
|---|---|
| `key_file` | required, absolute path |
| `public_addrs` | list of `address` or `address:port`. An entry without a port is an error if `listen.port` is 0 |
| `max_datagram` | 576-1452 |
| `padding_max` | 0-1024 |
| `junk` counts | 0-16, minimum not above maximum |
| `junk` sizes | 52 to `max_datagram`, minimum not above maximum |
| `watch_network` | `true` or `false`, since version 1.4.0 |

The padding and junk defaults are starting points to be tuned from captures. The program
reads keys only from a file, so they cannot appear in printed configurations. The library
gets them as a separate text and does not read `key_file` (section 7.1).

**Secrets in output.** All output of program and library passes a filter that hides network keys,
PEM blocks with a private key, the state of an enrolment and invitations. Nebula allows private
keys inside the configuration and prints the complete configuration in test mode.

**Values that end the node.** Nebula v1.12.0 accepts some values with which it panics or uses
up the memory, partly minutes later or after a reload that was reported as successful. Bok
refuses them at the start and with `-test`. In a reload, the program keeps the previous
value, reports the reload as failed and continues to run. Only values that can have this effect
are refused, all others are Nebula's business. [DESIGN.md](DESIGN.md) section 5.9 has the list.

**Strictness.** Bok refuses to start if the section is missing or broken. Broken
means: not a mapping, an unknown option, a wrong type, a value outside the table, or a
key file that is unreadable, breaks the rules in section 5.8, contains a key with a wrong
prefix or length, or on Unix is readable or writable by all users. Windows access lists are not
checked, because Go does not report them as file modes. Checks run before Nebula
starts, so `bok -test` reports the same errors. There is no option to run without the
disguise.

**Nebula's `listen.send_recv_error` and `accept_recv_error`** stay at their default,
`always`. Bok decides which errors leave the node (section 5.6). With `never`, recovery
after a crash takes the longer time, so Bok logs a warning.

**Several configuration files.** Nebula accepts a directory and merges its files. The
merge silently ignores a later `0`, `false` or empty list, and can hide a malformed
section behind a valid one. Bok therefore reads the files itself, by Nebula's rules
for file names, and requires the `bok` section to be in exactly one of them.

**Reload.** All options can be reloaded, and the key file is read again each time. An
invalid section is reported as a failed reload and Bok's old settings stay in force.
Changes to the rest of Nebula's configuration still apply. New settings are applied
once and take effect on all sockets together.

### 5.10 Counters

Bok registers its counters in the metrics registry that Nebula's statistics already
export: packets masked, unmasked, sealed and opened, decoys sent and received, and
packets dropped as foreign, wrong time, replayed or wrong destination, `recv_error`
held back, packets received per key, and the size of the nonce cache. They are
exported only if Nebula's `stats` section is configured. Drops are never logged one by
one. Log lines about them are limited to one per minute and reason.

### 5.11 MTU

Data packets do not grow, so Nebula's default `tun.mtu` of 1300 stays valid
wherever it works today. The largest relayed packet is 1364 bytes, which with
IPv6 and UDP headers exceeds a 1400-byte path. This is existing Nebula behaviour.
The documentation should recommend a lower `tun.mtu` for such paths.

Sealed packets are 52 bytes larger than the original. Handshakes with very large certificates may
exceed the path MTU and be fragmented, as in plain Nebula. Section 7.6 has the numbers and a
warning.

## 6. Implementation notes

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
and `WriteBatch` from at least two. Buffers for sealed and relayed packets come from
a pool. Local arrays passed through Go's
`cipher.Block` interface escape to the heap and must be avoided in the data path.

**Counter mode without allocation.** `cipher.NewCTR` allocates 512 bytes per packet,
and the resulting garbage collection cut relayed throughput by half. AES-GCM uses the
same stream, starting at counter 2, and does not allocate. Bok seals the body into a
scratch buffer with GCM, copies it back and discards the tag. A test confirms that the
result equals standard counter mode.

AES in Go runs in constant time only on processors with AES instructions. On others,
timing could in theory leak the network key, not Nebula's keys. FIPS builds are
not supported, because the sealed format uses XChaCha20-Poly1305.

**Cost**, measured with Go 1.27.5 on a recent x86-64 laptop processor:

| Operation | Time |
|---|---|
| Mask a direct packet | 20 ns, no allocation |
| Mask a relayed packet of 1364 bytes | 350 ns, no allocation |
| Mask a direct packet without AES instructions | 65 ns |
| Seal a 300-byte packet padded to 600 | 620 ns |
| Reject a foreign packet, 64 / 1232 bytes, per key | 260 / 700 ns |
| AES-256-GCM on 1400 bytes, for comparison | 360 ns |

TCP throughput of the finished program through the tunnel between network namespaces,
median of seven rounds that alternate with plain Nebula:

| Setting | Plain Nebula | Bok | Difference |
|---|---|---|---|
| Default | 3.09 Gbit/s | 2.95 Gbit/s | -4.3%, standard error 2.8 |
| UDP and tun offloads on | 8.45 Gbit/s | 8.64 Gbit/s | within noise |
| Through a relay | 2.43 Gbit/s | 2.22 Gbit/s | -9.6%, standard error 2.5 |

The latency did not change measurably. Direct tunnels meet the 5% goal on that machine, with
a margin smaller than the measuring error. The cost of relaying is the encryption of the
body. ARM hardware has not been measured.

## 7. Nebula as a module

Nebula is a normal dependency in `go.mod`, pinned to v1.12.0. `go.sum` verifies
that the upstream source is unmodified. `cmd/bok` loads the configuration, checks
the `bok` section and calls `nebula.Main`, as Nebula's own command does.

One thing is missing upstream. `nebula.Main` accepts a factory for the tun device
but creates the UDP sockets itself, and the types needed to assemble a node
without it are not exported. Bok therefore carries one patch:

| File | Change |
|---|---|
| `bok.go` | New file with the messages of Bok inside a tunnel (section 7.5), and two functions to test and close tunnels (section 7.8) |
| `outside.go` | Accept these messages and hand them over (5 lines) |
| `main.go` | Pass each new socket through `udp.WrapListener`, and fail if it is not set (4 added lines) |
| `interface.go` | Give the statistics code the unwrapped sockets (1 changed line), and a field for the handler of the messages |
| `udp/wrap.go` | New file with the `WrapListener` hook and `Unwrap` |
| `remote_list.go` | Keep at most 8 addresses from a DNS reply for a name in `static_host_map` |
| `handshake/bok.go` | New file with the size of the first packets and the warning about it (section 7.6) |
| `cmd/nebula-cert/bok.go` | New file with this warning for `bok-cert sign`, and the refusal of a certificate that nobody can read |
| `cmd/nebula-cert/sign.go` | Call it before the first file is written (4 added lines) |

The change for the statistics is mandatory on Linux. `NewUDPStatsEmitter` contains an unchecked
type assertion to the concrete socket type and panics at startup if it receives a
wrapper.

The change in `remote_list.go` has nothing to do with the sockets. Nebula sends handshakes, and Bok its junk, to
every address of a host. Without a limit, a hostile DNS server could use a node to flood
others. If a name has more than 8 addresses, the 8 lowest are used, so that the selection does
not change when the server rotates them.

**Build.** `make vendor` runs `go mod verify` and `go mod vendor`, then applies the
patch without tolerance for changed context (`patch -F0`). `go build` uses the result.
`vendor/` is generated and not committed.

- Without the patch the build fails, because the hook does not exist. If the hook is
  not set, `nebula.Main` returns an error. Undisguised traffic therefore needs a
  deliberate change to the code.
- `vendor/` is always rebuilt from scratch when `go.mod`, `go.sum` or `patches/`
  change. Go does not notice an outdated patch, and applying it twice fails.
- On a fresh clone, editors and `go vet` report an undefined name until `make vendor`
  has run. `go install` from the module path does not work for the same reason. Users
  need the makefile or a package.
- `go.mod` lists `nebula-cert` as a tool, otherwise it is missing from `vendor/`.
- `go mod vendor` leaves out test files. Nebula's own tests run on a separate patched
  copy of the module, with a small extra file that sets the hook.
- Go's `-overlay` option cannot replace the patch step: it does not accept files in
  the module cache.
- An upgrade means changing the version and rebuilding. If upstream has changed the
  patched lines, the patch step fails visibly.

Nebula's unit tests and end-to-end tests pass on the patched v1.12.0 source. The
patch also applies to master at `928dc0c`.

**Upstream releases.** Bok follows Nebula releases and must be rebuilt for every
Nebula security fix, since users cannot update the module on their own.

**Consequences for `cmd/bok`:**

- In test mode Nebula v1.12.0 prints the complete configuration, including a Nebula
  private key written directly into it. Bok hides such keys (section 5.9). The documentation
  should still recommend files for them, because other tools do not hide them.
- `nebula ctl`, the client for a running node, is in an internal package that Bok
  cannot import. The interfaces it uses are public, so `bok ctl` needs a small
  implementation of its own. The daemon must also start the control socket itself,
  with `localapi.Wire`. If `local_api.control.socket` is not set, both use
  `/run/bok/ctl.sock` instead of Nebula's path, so that `bok ctl` cannot reach a Nebula
  on the same host. The default must be set again on each reload, because Nebula
  replaces the settings.
- Certificates are made with `nebula-cert`, built from the same module. It is unchanged until
  version 1.1.0, and warns about large certificates from 1.2.0 on.
- The systemd notification code is part of Nebula's own command and has to be
  written again, a few lines.
- The Linux socket has a `Shutdown` method that Nebula finds by type assertion.
  The wrapper must expose it exactly when the wrapped socket does, or shutdown
  becomes unsafe (method hidden) or stalls (method faked).

The patch would become unnecessary if upstream accepted a socket factory next to
the existing device factory. That is a general feature for programs embedding
Nebula, unlike obfuscation itself, which a maintainer has described as unlikely
to be built into the protocol [7].

### 7.1 The library

`libbok` runs a node inside another process. It is made for an Android app, whose service
runs it in a process of its own. A build for Linux serves the tests.

```
 app (Kotlin, JNI)            VpnService, tun device, stored secrets
        |
 C interface                  16 functions, texts and JSON
        |
 cmd/libbok                   conversion of arguments and results, nothing else
        |
 internal/libbok              states, configuration from memory, results
        |
 internal/node                start, reload, stop, shared with cmd/bok
        |
 Nebula, internal/transport
```

- **Interface.** Texts are UTF-8, structured results are JSON. There are no callbacks: a
  thread of the app waits in `bok_wait` until the node ends. All functions may be called from
  any thread. At most one node runs at a time, with any number of starts per process.
- **Configuration from memory.** The app passes the YAML text, the network keys, and
  optionally the PEM texts of the certificates and the private key, which replace the options
  of the same name. Afterwards only PEM texts are accepted there. The library never opens a
  file that is named by a configuration.
- **Checks.** Everything is checked as strictly as in the program. A refused reload changes
  nothing.
- **Only the VPN socket.** Sections that would open other listeners or change the system are
  removed before Nebula sees them. For `sshd`, `stats`, `local_api` and the DNS server of a
  lighthouse there is a warning. Nebula's `dns` section is removed without one, because its
  content is handed to the app instead. This makes configurations usable that were written for
  computers.
- **The descriptors** of the tun device and, with `bok_start_names`, of the socket for lookups
  belong to the library from this call on. Each is closed exactly once, also if the start fails.
  Nebula closes that of the tun device only if the start gets as far as the device, so the library
  has to handle the earlier failures. It also makes this descriptor non-blocking, because Nebula
  could not stop otherwise.
- **The log** goes to a descriptor of the app. A slow, full or closed one must never block the
  node, so the library drops lines instead and counts them.
- **Panics.** The library catches a panic in a call. A panic in one of Nebula's goroutines
  ends the process, and Go offers no way to prevent this. The refused values in section 5.9
  remove the known causes. The app should run the library in a process of its own.
- **Signals.** The library handles no signals. It does not reload on SIGHUP and does not stop
  on SIGTERM.
- **Stability.** `BOK_INTERFACE` is the version of the interface. New fields in JSON results
  do not change it. The names of Bok's counters are part of the interface.

The app must keep the UDP socket of the library outside the VPN, on Android by excluding
itself. Otherwise a default route through the VPN would carry the packets of the VPN itself.

### 7.2 Enrolment of phones

**Purpose.** A phone needs a certificate, the CA, the network key and a configuration. Its
private key must not leave it, and the CA key must stay where it is. The enrolment carries
this in two texts, a *request* from the phone and a *reply* from the administrator. The same
procedure renews a certificate and delivers new network keys or a changed configuration. There
is no server, and nothing new answers on the network.

```
 phone                                      computer with the CA key
   |  1. bok_enroll_request                             |
   |  ---- request: name, two public keys ------------> |  2. bok enroll
   |                                                    |
   |  <=== telephone or in person: code of the ======>  |  3. the administrator types the
   |       request, code of the CA                      |     code of the request
   |                                                    |
   |  <--- reply: encrypted for the phone, ------------ |  4. certificate and reply are
   |  5. bok_enroll_open     signed with the CA key     |     signed
   |  6. the user types the code of the CA, only at the first enrolment
```

Both ends are in this repository and use the same package. The reply can travel by e-mail,
messenger, file or QR code.

**Procedure**

1. The phone creates a node key, or takes its existing one, and an encryption key for this
   request only. It shows the request as text and QR code, and a code of 16 characters.
2. The administrator passes the request to `bok enroll` as a file or through a pipe. It shows
   the suggested name, the VPN address, the groups and the validity.
3. The administrator gets the code from the user by telephone or in person and types it. The
   program compares it with the code of the request in front of it. It does not show the
   expected code.
4. The program signs the certificate, puts everything into the reply, signs the reply with the
   CA key and encrypts it for the phone.
5. The phone opens the reply and checks that it belongs to its request.
6. At the first enrolment, the user gets the code of the CA from the administrator and types
   it. App and program call it the *code of the network*. It is the same for every phone of the
   network, so both codes fit into one telephone call. `bok enroll` shows it before the question
   and at the end, `bok network-code` at any time. Later replies must come from a CA that the
   phone already has.

**What protects against what**

| Attack | Protection |
|---|---|
| Message that contains more than the request, such as a code or shell commands | The request is never pasted into the terminal. Additional text is an error |
| Request replaced, or its name changed | The code covers the complete request. The administrator types it, so a similar code is not overlooked |
| Many keys tried until a code matches | 80 bits, and each attempt costs 2^17 hash operations. With T suitable targets, 2^97/T in total |
| Reply read by others | Encrypted for a key that belongs to this request only |
| Reply replaced by one from a foreign CA | Known network: refused. First enrolment: the code of the CA differs |
| Reply for another phone, or an old reply for a new request | The signature covers a hash of the request |
| Signed reply passed on by its recipient to another phone | The same |
| Signature of a reply used as a certificate, or the reverse | Different signature scheme: Ed25519 with a context string |
| Configuration or network key changed | The signature covers all of it |
| Name with control, invisible or text direction characters | Refused at both ends |
| Harmful or oversized texts | Limits before decoding, one valid encoding only, no compression |

**What it does not protect against**

- *Codes sent the same way as the texts.* Whoever controls a messenger and can replace the
  request and the code in it gets a certificate for a key of his own, and can give the phone a
  network of his own. The codes help only over another channel.
- *A user who confirms the first enrolment without a comparison.* The phone then joins the
  network of the attacker. The program cannot detect this. The app should ask the user to type
  the code of the CA, instead of showing it with a button. It must share the request without its
  code, so that both do not travel in one message.
- *An administrator who is deceived by the caller.* The code shows that the request came from
  the phone of the person on the telephone, not who this person is.
- *Recognition.* Request and reply begin with `bokreq1:` and `bokrep1:`. A mail or messenger
  provider can search for that and learns who uses Bok, the name of the device, its public
  node key and the size of the reply. Where this matters, show the QR codes in person.
- *Suppressed messages.* An attacker can hold back a reply. The phone cannot know that a newer
  one exists.
- *A stolen phone or a stolen state.* The state of an open request contains the private keys.
  Together with the reply it is the complete identity of the phone.
- *A stolen CA key.* Its owner can issue certificates and replies.
- *A recording kept until quantum computers can break X25519.* It reveals the content of the
  reply. The private node key can then be calculated from the public one in the request.
  Nebula's handshake has the same limit.

**Time of the reply.** Several replies for one request are allowed, for example to correct a
mistake, and several requests can be open at once. An attacker who holds back a reply could
later let the phone return to old settings. Each reply therefore contains the time at which it
was created, according to the clock of the administrator's computer and covered by the
signature. The library reports it and does not judge it. The app stores it with the network
and asks the user before it replaces settings by older ones.

**Certificates.** The enrolment supports a CA with Curve25519 only. The certificate has the
version of the CA certificate, is valid for one year by default (decision 22) and never longer
than the CA. The issuer of the certificate is also the signer of the reply. A renewal should
come with a new node key. The existing key is possible too.

**Changing the CA** needs no new comparison on the phones, if the old CA introduces the new one:

1. All computers get a CA file with both certificates. Each phone gets a reply of the old CA
   that contains both.
2. All nodes get certificates of the new CA. The replies for the phones are now signed by the
   new CA and still contain both, because other nodes may still use old certificates.
3. When no node uses a certificate of the old CA any more, remove it from all computers. Each
   phone gets another reply, with the new CA only.

A phone that misses the first step refuses the reply of the second one. It has to be enrolled
as if it were new.

**This procedure must not be used if the key of the old CA may have been stolen**, because the
thief can introduce a CA of his own in the same way. Instead, create a new CA and new
certificates, and remove the old CA from all computers at once. On each phone, the user
deletes the network and enrols again as new, with a comparison of the code of the CA. The app
must allow this, but must never propose it when a reply comes from a foreign CA: that is what
an attacker would want.

**Lost phone.** The phone has a valid certificate, its private key, the network key and the
addresses of the lighthouses. Two things have to happen. The first closes the network to the
phone, the second restores the disguise.

*Block the certificates.* `bok enroll` and `bok invite` store every certificate that they sign.
`bok invite -list` shows the fingerprints of those in the directory `phones`. For each one of
the lost phone that has not expired, also earlier ones and those from corrected replies,
`bok-cert print -path FILE` shows the fingerprint. Add all of them to `pki.blocklist` on every
node, lighthouses and relays first, and reload. Nebula then closes existing tunnels, too. A
node without the entry still accepts the phone. Keep the entries until the certificates have
expired.

*Change the network key.* Create a new key with `bok keygen`, then:

1. Add it as the second line on all computers, and reload.
2. Send every other phone a reply with a key file that has the new key first and the old one
   second, and with the block list in the template. Until all phones have it, a phone with the
   new reply and one without it cannot reach each other reliably, even through a relay.
3. When all phones have it, move the new key to the first line on all computers. A phone
   without the new key is cut off from now on and needs a new reply.
4. Remove the old key on all computers.
5. Send every phone another reply, with the new key alone. Until then it still accepts the old
   key.

*Effort.* This takes two replies for each phone, and each reply needs a new request from the
phone and a comparison of its code. For ten phones these are twenty requests and twenty
comparisons. Step 5 can wait for the next renewal, but the change is complete only then.
Invitations are quicker here, one scan for each phone and step, but each of them contains a new
certificate (section 7.3, Renewal).

Until the old key has been removed from all nodes, including the phones, whoever has the lost
phone can recognise the traffic of the network and get answers from nodes that still accept
this key. He cannot read the traffic of others. If the phone is found again, treat it as a new
one with a new node key.

If the CA key was on the lost device, this is not enough. Then the procedure for a stolen CA key
applies.

### 7.3 Invitations

**Purpose.** An enrolment needs two texts, two codes and a telephone call. An invitation needs
one step on each side: the administrator runs `bok invite NAME`, the phone scans the screen.
Both ways exist side by side, and their result on the phone is the same.

```
 computer with the CA key                             phone
   |  1. bok invite tablet                              |
   |     node key, certificate, invitation              |
   |  ---- small QR codes on the screen, in turn -----> |  2. scan, look at one page, join
   |                                                    |
   |  or: encrypted file, by mail or messenger -------> |  2. open the file and
   |  ==== password, by telephone or in person =======> |     type the password
```

**The price.** The computer creates the private node key of the phone, and the invitation
contains it, together with the network key. This gives up the rule of section 7.2 that the
private key never leaves the phone, for this way only (decision 23). Where the rule matters, use
the request.

**What protects against what**

| Attack | Protection |
|---|---|
| Invitation photographed | None by the format. The program asks before it shows anything, uses the alternate screen, erases the codes, and ends the display after 5 minutes. Afterwards: treat it like a lost phone |
| Invitation left in a file, a log or the scrollback | It goes to the terminal only, never to stdout, and is not written to a disk except encrypted. The private key is never written |
| File read by others | Encrypted with a password of 80 random bits, made by the program, and a slow hash |
| File replaced by one of an attacker | He does not know the password, so his file does not open. An invitation without encryption is refused unless it comes from the camera |
| Invitation of a foreign network for a network that the phone has | The CA key signs the invitation. It only replaces settings if its signer is a CA that the phone already has |
| Old invitation shown again | The time of creation, as for a reply |
| Signature used as that of a reply or certificate, or the reverse | A context text of its own |
| Same VPN address given out twice | The program looks at all certificates in its directory and shows the address before it signs |

**What it does not protect against**

- *A photograph or a camera behind the administrator.* Whoever has the codes is this phone, until
  its certificate is on the block list of all nodes, and can recognise the traffic of the
  network until the network key was changed (section 7.2, Lost phone).
- *An invitation from the wrong person.* A phone that scans the screen or a printed code of an
  attacker joins the network of the attacker. The app must show the name of the network and the
  routes, and say that an invitation must come directly from the administrator.
- *File and password sent the same way.* Whoever can replace both can also lead the phone into a
  network of his own.
- *A compromised computer of the administrator.* It has the CA key in any case.
- *Recording terminals.* A program such as `script`, a shared screen or a recording of the
  session contains the codes.
- *Another member of the network.* An invitation is not bound to a device. A member can show
  his own to somebody else, whose phone then runs with a key that the member knows. The app
  therefore compares name and address when it replaces the settings of a network, and asks if
  they differ.
- *One invitation on two phones.* Both then have the same address and key and disturb each
  other. An invitation is for one phone.

**Settings of the phone.** They come from a template, as for `bok enroll`. `bok invite
-settings` creates it once from the configuration of a node, with only what a phone needs.
DESIGN 14.3 lists the options.

**Addresses.** The certificates that the program finds are the record of what was given out.
There is no second list that could differ from them. Certificates of phones are kept in the
directory `phones`, because their fingerprints are needed to block them.

**Renewal.** An invitation for a name that has a certificate there keeps its address and
groups. It always contains a new node key and a new certificate. The earlier one stays valid
until it expires or is blocked. This also applies if only the network key or the settings are
to be changed, so a lost phone can have several valid certificates. `bok invite -list` shows
all of them.

### 7.4 Automatic renewal

**Solved for phones since version 1.3.0,** together with settings and network keys (section 7.7). It
follows the first direction below. Computers come next, and for them the following still applies.

**Problem.** Every certificate has to be renewed by hand before it expires. A phone needs a new
invitation or reply, a computer a new certificate file and a reload. The app shows a hint 14 days
before. On computers nothing warns. A certificate that is forgotten cuts its node off, and with
it perhaps the only way to repair it. This does not scale with the number of nodes, so automatic
renewal is a requirement (decision 24).

**What a solution must do**

- renew phones and computers without an action on the device, long enough before the end. The user
  of a phone confirms nothing as long as name, addresses and routes stay the same
- not renew a certificate that is blocked, or whose device was removed
- keep name, addresses and groups. A device must not be able to change them
- open no port on the Internet. A service may only answer inside the VPN
- also deal with a phone that sleeps for days or is switched off for weeks, and therefore comes back
  only after the end of its certificate, and with the end of the CA itself
- tell the administrator when a renewal fails

**What limits the solution**

- Nebula 1.12.0 knows no intermediate CAs. The CA that signs a certificate must be in `pki.ca` of
  every node. Several CAs side by side are possible.
- A CA can be limited to networks and groups, and all nodes check this. It cannot be limited to
  names, but firewall rules can use names.
- A running node takes over a new certificate with a reload if its networks stay the same.
- A certificate contains no secret. If the node key stays the same, a new certificate can be sent over
  any channel, and only its device can use it.
- The Debian service cannot write to `/etc/bok`.

**Directions to examine**

| Direction | For | Against |
|---|---|---|
| Sign all certificates in advance with one command, and let the nodes fetch them from a node inside the VPN | The CA key stays offline. The node that hands them out needs no secret | One action of the administrator in each period remains. The node keys stay the same for longer |
| A service inside the VPN that signs on request, with a second CA of its own, limited to the networks and groups that it may renew | Nothing to do by hand, short validity possible, so that block lists stay short | A CA key that is always online. Whoever takes over the service can issue certificates within these limits, with any name |

The owner favours the second direction (2026-12-30), and the work on it is postponed. It needs a
new look at decision 21, no enrolment server. Its design has to answer above all how the key of the
second CA is protected, how the names in its certificates are kept under control, and how a stolen
key is replaced. Both directions can also be combined.

Section 7.7 fulfils the list above for phones as follows: `bok update` can run by a timer, so no action
remains in each period. It refuses a certificate on the block list of the template. A phone cannot
change its values, and no port is opened. A phone that sleeps for days follows when it wakes up, one
that comes back after the end of its certificate needs an invitation. The administrator sees failures
with `bok ctl bok-updates` on a lighthouse.

### 7.5 Names of hosts

**Goal.** The user of a phone types `nas.bok` and reaches this host of the VPN. The phone holds the
list of known names itself. It fetches the list from the lighthouses and keeps it, so names also
work when no lighthouse answers. The administrator needs no setting for this, and nodes with 1.0.0
can stay in the network.

**The rule.** Bok resolves the names in its zone, `.bok` by default. Everything else, also every
name without a dot, goes to the general resolution of the phone. Nodes are registered with their
complete name, `nas.bok`, in the certificate.

**Decided by the owner on 2026-12-30:** this rule, one zone for each network with the default
`.bok`, the list on the phone, fetched from the lighthouses, fixed names for devices without Bok, no
DNS server on which all lookups depend, and that every member of the network may see the names of
all nodes, enabled by default.

```
 lighthouse                                   phone
   |  collects the certificates of            |  app asks for "nas.bok" or "example.com"
   |  all nodes that contact it               |        |
   |                                          |  library, between tun device and Nebula
   |  <-- request ------------------------    |        |-- nas.bok: answers from its list
   |  --- certificates, in parts -------->    |        |-- example.com: gives it to the app, which
   |      inside the tunnel, before the       |            asks the network below, with the
   |      firewall                            |            Private DNS setting of the user
```

**When names stay inside.** Names in the zone, also unknown ones, and addresses of the VPN do not
leave the phone *while the node runs with lookups* and the program asks Android's resolver. They can
go outside

- while the VPN is off, starts or starts again
- all the time if the user has set a fixed provider for Private DNS. Android can then resolve no
  name at all as soon as a VPN sets a DNS server, so the app sets none
- if a browser or another app uses a DNS server or encrypted DNS of its own

Whoever answers there can also lead the user to a page of his own under the name of the host. The
app must therefore open a host only while the node runs with lookups. "Block connections without
VPN" in Android reduces the gap in the first case, but according to reports lookups can pass while a
VPN is changing.

**The list consists of certificates.** Name and addresses of a node are in its certificate, and the
CA has signed them. The phone checks every one against its CAs and its block list. A lighthouse can
leave out names but not invent any. There is no second record that could differ from what the
administrator has signed, and the CA key is not needed for it.

**Fixed names** for devices without Bok, such as a printer behind a node, are in the settings of the
phone. The CA key signs these with the reply or invitation (sections 7.2 and 7.3). A lighthouse does
not hand them out, because the phone could not check them. DESIGN 15.13 has a complete example.

**Which name belongs to a host**

| Name in the certificate | Answered as |
|---|---|
| `nas.bok` | `nas.bok` |
| `nas`, for networks that already use such names | `nas.bok` |
| `desk.lab`, `google.com`, `google.com.bok` | not at all, the app shows the host without a name |
| `Living room`, names with letters outside ASCII | the same |

- **The zone belongs to Bok completely.** Everything inside of it is answered by the phone. Outside
  of it only addresses of the VPN are. So no certificate can take over a public name, and `desk.lab`
  goes to the general resolution. The zone is a setting and may have several labels, such as
  `bok.example.com`. It comes from the administrator and is signed.
- **Why `google.com.bok` is refused.** The zone is set as search domain. Android then also tries
  `google.com.bok` when the lookup of `google.com` fails. An attacker who disturbs DNS in a WLAN and
  has a node with this name would get the visitors of the real site. A name from a certificate
  therefore has exactly one label in front of it.
- **Names without a dot** are not registered and not answered. Because of the search domain, Android
  itself asks for `nas.bok` when somebody types `nas`. For `printer` it learns that `printer.bok`
  does not exist, and then asks for `printer`, which goes to the general resolution. So a device at
  home can still be found by its name, if the app looks it up as Android would without the VPN.

**Two certificates for the same thing**

- *Same address:* it belongs to the newest valid certificate that contains it. So `backup`
  disappears when its address goes to the new node `guest`, and backups do not end up there. This
  also covers renewals.
- *Same name, no address in common:* the name is ambiguous and not answered. If the newer one won, a
  phone that got the name of the NAS by mistake would receive the passwords for the NAS. A
  certificate still counts for this rule 30 days after its end, so a late renewal does not open the
  way.
- A fixed name takes precedence over both.
- **Way out for a host with a new address:** put the fingerprint of the old certificate into
  `pki.blocklist` of every lighthouse and reload. `bok ctl bok-names` shows it. The old certificate
  should be blocked in any case, since its key would still be accepted. Until then a fixed name
  helps. A host that was first renewed from `nas` to `nas.bok` and then got a new address can need
  this twice: once its certificate `nas.bok` is blocked, the older one `nas` appears.
- **Way out for two hosts with the same name:** sign a new certificate with another name for one of
  them and install it. Only then block its old one. A lighthouse closes the tunnel of a blocked
  certificate, so the other order takes a computer off the network.
- `bok invite` and `bok enroll` warn before they sign a name that would collide with a known one,
  comparing the answered names. So `NAS` and `nas` count as `nas.bok`. They also warn if the new
  certificate takes the address of a host with another name.

**How a phone asks a lighthouse.** Nebula's firewall drops a packet of another node before it
reaches the tun device. These ways were compared:

| Way | Patch | For | Against |
|---|---|---|---|
| **Message of its own inside the tunnel** (chosen) | about 60 lines, of them 7 in two existing files | No firewall rule, address, port or listener. Needs no tun device. The sender is known by his certificate | A patch on the path of received packets |
| Rule added to the firewall by Bok, service in a wrapped tun device | none | Uses only public interfaces | Changes the firewall behind the back of the administrator. The wrapper is in the path of all data of a lighthouse. Needs IP and UDP code on both ends |
| The same with a normal listener | none | Little code | Needs a tun device, which a lighthouse may have disabled |
| Nebula's DNS server | none | Exists | Rule and options by the administrator, no list, no proof by certificates |
| New type of Nebula's lighthouse messages | larger, generated code | Fits the subject | Collides with changes of Nebula in the same file |

The message is a control message of Nebula with a subtype of its own. Nebula 1.12.0 drops an unknown
subtype before it decrypts the packet, so nodes with 1.0.0 ignore it and keep the tunnel.
Experiments showed that it passes a lighthouse without inbound rules, works through a relay, and
delivers correct replies under load. A lighthouse keeps no state for a phone, and a reply is never
longer than its request, so nobody can use a lighthouse to flood others. The format of Bok's packets
does not change.

**Where a lighthouse gets the certificates.** Every node keeps a tunnel to its lighthouses, and
Nebula has the certificate of each peer in memory. Every 10 seconds the lighthouse takes new ones
from there and stores them in `/var/lib/bok/names`. Certificates from the administrator are not
needed. What was stored is removed only when a newer certificate replaces it that the CAs and the
block list accept, or if there is no room. A wrong clock or a CA that is missing for a while
therefore removes nothing: the check against CAs, block list and time applies when the list is made.
If a renewed certificate was stolen and blocked, the node can go back to the one before. If there is
no room, certificates that are not accepted go first. In a full store, one that is missing for a
while can therefore be lost until the node contacts the lighthouse again. A node that is switched
off stays in the list, a dismantled one until its certificate is blocked or has been expired for 30
days.

**Several lighthouses** can know different nodes. The phone keeps one list for each and uses all of
them together. If one does not answer, its last list stays in use. A lighthouse can only be reached
directly, because Nebula 1.12.0 knows no relays for lighthouses. If one is out of reach, the list of
another one helps.

**Lookups on the phone.** The app sets the VPN address of the first lighthouse as the DNS server. It
is routed into the tunnel in any case and cannot collide with the network that the phone is in. The
library takes the packets to its port 53 out of the stream, so they never reach the lighthouse.

- **Foreign names** go through a socket pair to the app, and it asks the network below. Android's
  function for this respects encrypted DNS, which a query of the library would not.
- **Every answer fits into one UDP packet**, up to 8192 bytes, also above the MTU. This is the size
  of the buffer in Android's resolver. TCP to port 53 and everything to port 853 is refused at once.
- **An unknown name in the zone** makes the library renew the list, at most every 30 seconds, or
  every 8 seconds as long as the phone reaches no lighthouse. The query waits for it at most 2
  seconds, but not for lighthouses that have turned out to have version 1.0.0. A host that is
  new in the network can therefore be unknown for up to 50 seconds after it has contacted a
  lighthouse.
- **Without lookups** the list is fetched, too, and the app can show it. If no lighthouse answers
  after the start, the library asks again after 8 seconds, 30 seconds, 2 minutes and then every 10
  minutes, and when the network changes. This ends with the first complete list. With lighthouses of
  version 1.0.0 only, it goes on every 10 minutes, because a bad network can look the same. If much
  data never becomes a list, the phone asks less and less often, at the end once an hour.
- **After that, no timer runs** while nothing is looked up. The list is renewed when it is used and
  older than an hour.

**Alternatives for the other choices**

| Choice | Rejected | Reason |
|---|---|---|
| Certificates as the list | Names signed by the CA key | A signature for every new host, so the CA key would be in use all the time |
| Zone as search domain | No search domain | Android would ask for `nas` outside at once |
| One zone | Several zones, or every ending that is not public | Nobody needs a second one. The list of public endings changes, and a node could then own a name that becomes public later |
| Names without a dot are left to the general resolution | Answered from the list, or kept inside if unknown | Decision of the owner. Names of devices at home can still be looked up |
| DNS address of a lighthouse | An address of its own, or that of the phone | The first needs a route and can collide with a network of the user. Linux delivers the second locally |
| Section `bok_names` | Options in the section `bok` | 1.0.0 refuses unknown options there and would not start |
| One function for the list of hosts, with or without a node | Only on a running node | The app shows the hosts before it connects |

**What it does not protect against**

- *A foreign network that answers names without a dot.* If `nas.bok` is not known, because the phone
  has no list yet or the name is ambiguous, Android goes on with `nas`, and this goes to the DNS
  server of the network below. That server learns the name and can answer with an address of its
  own. `nas.bok` never goes there while the node runs with lookups.
- *Hacked lighthouse.* It can leave out names, and show a certificate that was blocked later but is
  still valid, because the block list of a phone comes with its settings. If it leaves out the
  certificate of the NAS and the administrator has signed the same name for somebody else, the name
  leads there.
- *An administrator who signs a wrong name* in spite of the warning. The CA vouches for every name.
- *A zone that exists on the Internet.* All real names in it are hidden on the phones. A zone of one
  or two labels causes a warning, except `bok`, `internal` and `home.arpa`. The rule needs no list
  of public endings, but overlooks a case such as `example.co.uk`. Refused are `local`, `localhost`,
  `onion`, `invalid` and the rest of `arpa`. The app shows the zone and the fixed names before it
  joins a network.
- *Apps on the phone.* Each one that uses the VPN can look up all names, address by address. One
  that sends floods of queries can disturb the lookups of the others.

**Privacy.** This is confirmed by the owner. The list tells every member of the network the names,
addresses, groups, public keys and validity of all nodes, also of those that are switched off. An
upgraded lighthouse does this without being asked to. Groups and keys cannot be left out, because
the signature covers them. A member can learn the same for each node that is online by contacting
it. The finder of an unlocked lost phone gets the list without this effort, and keeps the stored one
after the phone was blocked. A lighthouse with `enabled: false` hands out nothing.

**Limits**

- About 700 nodes for each lighthouse, 128 KiB. More are left out, with an entry in the log. **An
  ambiguous name can become a normal one this way:** if the certificate of the NAS is left out and
  the same name was also signed for a phone, the name leads to the phone.
- After a new list, a phone asks this lighthouse again later the longer the list is: after 1 minute
  with 100 nodes, 2.5 with 350, 4.5 with 700, at most 5. In a large network a new host can therefore
  appear later. Otherwise a hostile lighthouse could keep phones busy.
- Large networks on bad lines: a transfer that breaks off begins again from the start, and ends
  after 120 seconds in any case. With much data and no list, the pauses also become longer. In a
  simulation with 100 runs each, without lookups and `bok_rebind`, the list of 700 nodes took 4
  minutes in the median and up to 3 hours if 10% of the packets are lost in each direction. Within 3
  days it arrived in 28 runs with a round trip of 0.8 s, and in 3 runs with 20% loss. 350 nodes: 1
  minute and up to 1 hour with 10% loss, 1 minute with 0.8 s. 60 nodes with 20% loss: less than 1
  minute in the median, up to 33 minutes. With the smallest `max_datagram` of 576, 700 nodes only
  arrive if a round trip takes at most about 250 ms.
- A reload changes neither the DNS servers nor the search domains of the phone, and names of the
  former zone fail until the next start. The app is told that a restart is necessary.
- The DNS server of a website can answer with an address in the VPN, with Bok as without it.
  Services in the VPN should not trust a browser only because it is on the phone.
- With lookups, the library is roughly 1 to 3% slower than version 1.0.0, at about 2700 Mbit/s on
  amd64. A lighthouse is as fast as before (DESIGN 15.15).
- `bok ctl bok-names` shows the list of one lighthouse. Phones use those of all lighthouses, so
  equal names in two lists are only noticed by the phone.
- Chrome 124 sends `nas.bok` typed into its address bar to the search engine. `nas.bok/`,
  `http://nas.bok`, links and other apps work, and so does a zone below `home.arpa`. `.bok` is
  neither public nor reserved. If it becomes public one day, phones do not see the names in it.
- New fixed names and another zone need a new reply or invitation for each phone.
- `printer.local` arrives as a foreign name, and the app asks the network below for it (not tested
  yet).
- A DNS server that runs on the first lighthouse cannot be reached from the phone, unless the
  section `dns` names it.
- With a route for all traffic through the VPN, foreign names still go to the network below. Whoever
  does not want this sets the section `dns` with `match_domains: []`.
- Not part of it: names on computers, which need entries in `/etc/hosts`, names in other scripts, a
  choice of the hosts or of the recipients, reverse lookups in networks behind a node.

**Together with 1.0.0.** With an old lighthouse only, a new phone knows fixed names and a list
stored earlier. With both versions it knows all nodes that have contacted a new lighthouse. The
nodes themselves can keep 1.0.0. For old phones, and for an app that calls the library as before,
nothing changes. Settings with the section `bok_names` work with 1.0.0, which ignores it.

**Later.** Computers can use the same messages and rules. The messages carry a kind, so that the
renewal of certificates (section 7.4) can use this way through the tunnel, too. Not in 1.1.0, but
possible without a change of the format:

- 51 to 350 bytes for the first request without a list, as with one. This helps most in networks
  whose lighthouses still have version 1.0.0
- random times for the repetitions and the rounds
- continuing a transfer that broke off instead of beginning again

### 7.6 Groups and large certificates

Since version 1.2.0, approved by the owner on 2026-12-31. Formats, texts and tests are in
[DESIGN.md](DESIGN.md) section 16.

**Groups are visible.** Firewall rules let nodes in by the groups in their certificates. If an
administrator forgets them for a phone, it connects, some computers do not answer, and nobody sees
why. So the library reports the groups of the own certificate and those of the hosts in the list,
and `bok invite` and `bok enroll` warn if a phone gets none although others have some.

- The groups of others are foreign text. They are cleaned like names and limited to 64 characters
  each and 256 for each certificate. This never touches the firewall.
- A field of its own says that the list is not exactly that of the certificate. A sign inside a text
  could be part of a real group, and two long groups with the same beginning would look the same.
- Nothing new becomes visible: every member of the network can read the certificates of all nodes
  already (section 7.5).

**Large certificates.** Each handshake contains the whole certificate, and every group makes it
longer. From about 70 groups with 10 characters, the first packets have more than 1232 bytes, and
from about 90 they are divided into fragments. With the curve P256 it is about 65 and 85. Where a
network drops those, two nodes never connect, without a word about the reason. This is the same in
plain Nebula, where the packets are 52 bytes shorter. Now the program that signs warns, and so does
the node itself.

- **The size counts, not the number of groups.** Few long names or many networks have the same
  effect. The size can be calculated exactly from the certificate. The formula was compared with 400
  values from real nodes.
- **A warning only.** A network with large certificates can work well for years, and nothing that
  works today may stop. The one exception never worked: `bok-cert` could write a certificate that
  nobody can read.

| Rejected | Reason |
|---|---|
| Limit on the number of groups | 230 short ones are harmless, 40 with 20 characters are not |
| Refusing large certificates | They work wherever fragments arrive |
| Dividing handshakes in Bok | A new format on the wire, and old nodes could not connect |
| Program of our own around `bok-cert` | It would have to understand all flags of `sign` to find the certificate, also on stdout, and there would be two programs |
| Copy of `sign.go` in this repository | About 500 lines that have to be compared with each version of Nebula |
| Warning only at the start of a node | Too late: the certificate is on the computer by then, and the person who can change it is another one |
| Calculation in an internal package of Bok | `bok-cert` cannot import it, so there would be two calculations and two texts |
| Real groups in one field, cleaned ones in another | Everybody would show the wrong one some day |

The addition to the patch consists of two new files, which cannot collide with changes of Nebula,
and of four lines in `sign.go`.

### 7.7 Automatic updates

Since version 1.3.0, approved by the owner on 2026-12-31. Formats, rules and tests are in
[DESIGN.md](DESIGN.md) section 17.

**Purpose.** A phone needs a new certificate from time to time, new settings when a computer or a
group is added, and now and then a new network key. Today each of these takes an invitation or a
reply, and an action of the user (section 7.4). With updates, the administrator's computer makes one
**package** for each phone, and the lighthouses hand it out. The user confirms nothing as long as
addresses, routes, DNS servers and the zone stay the same.

```
 computer with the CA key            lighthouses                      phone
   |  bok update, one call per phone    |                                |
   |  ---- package, any way ----------> |  directory, reload             |
   |                                    |  <--- question, every hour --- |  inside the tunnel
   |                                    |  ---- package, in parts -----> |  signature, then content
   |                                    |                                |  store, start again, try out
   |                                    |  <--- "in use" --------------- |
   |  <--- bok ctl bok-updates -------- |                                |
```

A package contains what a reply of section 7.2 contains: CA certificates, the certificate of the
phone, network keys and settings. It is always complete, so these always fit together. It is
encrypted for the node key of the phone and signed with the CA key. Lighthouses only store and hand
out. They sign nothing, decide nothing and hold no CA key, so decisions 20 and 21 stay as they are.
The function is off by default at both ends.

**What protects against what**

| Attack | Protection |
|---|---|
| Package read by a lighthouse, or on the way to it | Encrypted for the node key of the phone |
| Package changed or invented | Signature with the key of a CA that the phone has. It covers the encrypted content, so a phone parses nothing that this CA has not signed |
| Older package that is still validly signed | The time of creation is under the signature. A phone takes only a greater one than that of its settings, which can also come from a reply or an invitation |
| Hacked lighthouse that pretends a package from the far future, so that the phone ignores all others | Times count only after the signature was checked |
| Package that the signing computer has made with a clock far ahead | The lighthouse refuses it at the reload, and a phone ignores it, if it is more than one day ahead of their clocks |
| Package for another phone | It names the node key, and only this one can decrypt it |
| Signature of a package used for a reply, an invitation or a certificate, or the reverse | A context text of its own |
| One lighthouse that hands out nothing, or something old | The phone asks all of its lighthouses |
| Lighthouse used to flood others | A reply is never longer than its question and goes back through the same tunnel |
| Phone that gives itself other groups, another name or address | It cannot ask for values. A certificate with another key, name or network is refused |
| Mistake that would cut off all phones | A phone keeps the old settings until a lighthouse has answered with the new ones, and goes back to them otherwise |

**What it does not protect against**

- *A stolen CA key.* Its owner can issue any certificate, as before. In addition he can now change
  all settings of all phones within about an hour and without a word, if he also controls a
  lighthouse or the way to it: lighthouses, CAs, block list, firewall. The answer to a loss is a new
  CA and a new enrolment. To notice it: the lighthouses report the time of each package, and one
  that the administrator does not know is an alarm. The app shows a change of the lighthouses or CAs.
- *The computer that signs is the authority.* If it signs by a timer, the CA key is always at hand
  there. Whoever can write its templates and its list of nodes needs no key: his changes are signed
  with the next call. All of it deserves the same strict protection.
- *A hacked lighthouse that withholds.* If all lighthouses of a phone do, it learns of nothing. The
  administrator sees that the phone does not follow, if one honest lighthouse is asked as well.
- *What a lighthouse sees.* Node key, time of creation, signer and size of each package, when a
  phone asks, and which package it uses. The first is in the certificate that it knows anyway.
- *Lies of a phone.* The report comes from the phone. A thief can say that a package is in use.
- *A stolen phone, or a photograph of an invitation.* Whoever has the node key gets each package
  until the certificates of the phone are blocked, and with it each new network key. **So a change
  of the network key alone no longer locks him out.** The order is: block on all lighthouses first,
  then change the network key. **All certificates that were signed for the phone and have not
  expired have to be blocked,** because each of them opens the network. With a validity of one year
  and a new one every month these are about twelve. `bok update` therefore keeps them together in
  one file, and signs no new certificate if only settings or keys change.
- *A node key that becomes known later.* It opens all packages that somebody has kept, with the
  network keys and settings in them. The key stays the same with each update. Only an invitation or
  a request with a new key changes it. The same holds for somebody who can calculate it with a
  quantum computer one day, as for replies.
- *Somebody who blocks the connection of a phone* after it has got new settings. It goes back to the
  old ones and tries the new ones again, three times in all. The report shows it.
- *Settings that work badly.* A phone notices only whether a lighthouse answers, not that a firewall
  rule is too strict. A new template should go to one phone first.

**Which key encrypts.** The node key, which Nebula uses for its handshakes. The administrator has
its public half in the certificate, so no phone has to send anything. The specification of the Noise
protocol advises against a second use of such a key without a careful analysis. DESIGN 17.4 contains
one: a phone decrypts only what the CA has signed, and Nebula's handshake gives an attacker nothing
that helps him with a package. An independent review agrees, on two conditions: the key gets no
third use, and the analysis is repeated when Nebula changes its handshake. **There is no published
proof for this combination.**

**Taking over and going back.** The app keeps the old settings beside the new ones and starts the
VPN again. For up to 7 seconds the connection is unsteady, which the owner has accepted. When a
lighthouse has answered, and the VPN has run for two more minutes, the old settings are deleted. If
none answers for some minutes, or if the VPN crashes, the phone returns to the old ones, and tries
the new ones twice more before it gives them up. A change in the running node was rejected, because
an existing tunnel and a remembered address hide broken settings until the next start, when the old
ones are already deleted. A new tunnel is no proof either: it can exist in the phone although the
lighthouse has refused its certificate. Only an answer is.

**Changing the CA** works as in section 7.2, now without an action on the phones: both CAs to all,
then certificates of the new CA, then the new CA alone. Three things are different:

- The next step for a phone comes only when the report shows that it uses the package of the step
  before. A lighthouse has one package for each phone. If it was replaced too early, a phone that
  was off would get a package of a CA that it does not know.
- At least one lighthouse keeps its certificate of the old CA until the last phone has both CAs.
  Otherwise a phone that was off cannot connect to fetch anything.
- It has to begin early. No certificate is valid for longer than its CA. In the last year of the CA,
  the certificates of all phones therefore end on the same day as the CA. A phone that is off from
  before the first step until this day needs a new invitation. A year before the end is a good time.

**Changing the network key** is described in section 7.2. The two rounds of replies become packages.
A node accepts all its keys, but it sends only with the first. **A phone that knows only the old key
loses the network as soon as the lighthouses send with the new one, although they still accept the
old one.** So the waiting time for phones that are off lies before this step: the lighthouses have
the old key first and the new one second for as long as possible, for example 90 days. After a loss
nobody can wait that long, and phones that were off need an invitation.

**An expired certificate** cannot be renewed this way, because the phone gets no tunnel. A service
that answers without a certificate was rejected by the owner. With a validity of one year and a new
certificate every month, a phone has to be off for eleven months.

**Computers** come later and are not part of the first version. The service may not write to
`/etc/bok`. A command of root, started by a timer, could take the package from the running node and
write certificate, CAs, network keys and block list. The settings of a computer belong to its
administrator, so its package would have none. The format allows this already.

**Alternatives**

| Rejected | Reason |
|---|---|
| Certificate, settings and keys by three mechanisms | A phone could have new settings and an old key. Three formats, three reports |
| Service that signs on request (section 7.4, second direction) | A CA key on a node that everybody can reach. Here the key can be on a computer that no phone reaches |
| Second CA for issuing | Decided by the owner: too complicated for what it saves |
| Signature inside of the encryption, as in a reply | Everybody who knows the node key could reach the decryption and the parser of a phone |
| A key of its own for the encryption | Each phone has to send it to the administrator first. See DESIGN 17.4 |
| Download from a web server | A second service with a name, an address and a certificate, outside of the VPN |
| Certificate must end later than the present one | Near the end of a CA all of them end on the same day, so nothing could be changed any more, not even the CA. It would also prevent a change to a shorter validity |

**Traffic.** A question and its answer have about 1040 bytes on the line (measured), so with two
lighthouses about 45 KB in a day (calculated). A package for a phone with 7 hosts in its settings
has about 1300 bytes and takes 3 questions (measured). For an observer these are packets of random
length like those for the list of names. He sees that the phone connects again. If all phones do
this within an hour, he can guess that there was an update.

### 7.8 Changes of the network

Since version 1.4.0, approved by the owner on 2027-01-01. Rules, limits and tests are in
[DESIGN.md](DESIGN.md) section 18.

**Purpose.** A phone leaves the Wi-Fi, and the address under which it has reached a computer at home
no longer works. Nebula notices this only by its timers, and the connection pauses for about 20
seconds. The same happens on the way back, if the router at home does not allow its public address
from inside. Now it takes about one second. The app calls `bok_rebind` after a change, as before.

**Principle.** The node tests the tunnels in use, and listens whether anything arrives. Only one that
stays silent gets a new handshake, beside the old one. When the new tunnel is ready, the node closes
the old one at both ends, because Nebula could go back to it otherwise. So

- a tunnel that still works is not touched, and a call without a change costs almost nothing,
- a tunnel that nobody uses causes nothing until somebody uses it,
- other nodes need no change, whatever version they have,
- without a call, nothing is different from before.

A tunnel through a relay gets one attempt for a direct way, so a phone that comes home no longer
stays at the relay.

**Limits.** After a longer time without a network, when all tunnels have ended, a new connection can
still take some seconds, as before. So can a tunnel in which there was little traffic and only the
peer has something to send.

**Traffic.** Each tunnel in use sends one small packet after a change and gets one back. A handshake
looks like every other. An observer who sees both networks can see that the device has moved, as
before.

### 7.9 Changes of the network on Linux

Since version 1.4.0, decided by the owner on 2027-01-01. Rules and tests are in
[DESIGN.md](DESIGN.md) section 19.

On Linux the program notices a change itself and then does the same as on a phone, unless
`bok.watch_network` is `false`. It asks the system from which own address it would send to the other
nodes, and acts only if this has changed. So servers stay quiet when containers, bridges or other
VPNs come and go. Lighthouses do nothing of this kind. If changes cannot be watched, the node says so
once and works as before.

## 8. Repository, build and packages

```
cmd/bok/              the bok program, including "bok keygen", "bok enroll",
                      "bok network-code", "bok invite" and "bok ctl"
cmd/libbok/           the C interface of the library and its header
internal/codec/       wire formats, keys
internal/transport/   socket wrapper, replay cache, decoys, counters
internal/config/      the sections bok and bok_names, and the key file
internal/names/       names of hosts: lists, rules and messages
internal/resolver/    names of hosts: DNS queries of a phone
internal/node/        start, reload and stop of a node, for program and library
internal/libbok/      the library without its C interface
internal/enroll/      requests, replies, invitations and codes, for both ends
patches/              the Nebula patch
test/                 network tests with real binaries
debian/               Debian packaging
doc/                  documentation
build-tools/          scripts used by the makefile
Makefile              vendor, patch, build, test, deb
```

**Toolchain.** Nebula v1.12.0 needs Go 1.27.3 or newer. Debian testing and
trixie-backports have 1.27.5. Debian stable (1.24) and the packaged versions in
Ubuntu 24.04 and 26.04 are too old. Builds set `GOTOOLCHAIN=local`, so that Go does
not download another version. Binaries are static and built with `-trimpath`.

**Debian package**, the main form of distribution on Linux, for amd64 and arm64:

| Content | Note |
|---|---|
| `/usr/bin/bok` | |
| `/usr/bin/bok-cert` | `nebula-cert` renamed, because Debian's `nebula` package owns that name |
| `bok.service` | runs as system user `bok` with `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, the latter for ports below 1024. Systemd creates `/var/lib/bok`, mode 0700, in which a lighthouse stores the list of names (section 7.5) |
| system user `bok`, `/etc/bok` | directory owned by root, group `bok`, mode 0750. Key files have mode 0640 |
| example configuration, manual pages | in the documentation directories, no active file in `/etc` |
| licence notices | Bok, Nebula, all linked modules with their NOTICE files, and the Go standard library |

The service is neither enabled nor started on installation, because there is no valid
configuration yet. An upgrade restarts it only if it is running, and does not stop it
beforehand, since the VPN may be the administrator's only way in
(`dh_installsystemd --no-enable --no-start --restart-after-upgrade`). The user is
created through `sysusers.d`, `/etc/bok` through `tmpfiles.d`, and `/run/bok` by
`RuntimeDirectory=bok` in the service. The user must be created first. Debhelper level
13 does not call `dh_installsysusers` by itself, so `debian/rules` calls it before
`dh_installtmpfiles`. With `--no-start`, the debhelper of Debian 13 does not stop the
service on removal either, so `bok.prerm` does. `systemctl reload` uses `bok ctl reload`,
which reports a configuration that cannot be used, while SIGHUP cannot. A purge keeps
`/etc/bok` unless it is empty, because it contains private keys, and removes the list of names. The
package recommends a
time service. The package is built with `debhelper` from vendored and
patched sources without network access. Static linking needs a lintian override.

**Distribution.** The repository contains the source, and everyone can build their own
version from it. In addition, a Debian package is published. Nothing is built on GitHub.

- *From source:* clone the repository and run `make`, or `make deb` for a package. The
  program needs Go 1.27.3 or newer, `make` and `patch`, no C compiler, and network
  access for the first download of the Go modules. The package also needs the Debian
  build tools listed in `debian/control`. This is tested for the program with an empty
  module cache.
- *Published package:* built by the maintainer with `make deb` from the tag, and published with
  a checksum on the page of the releases on GitHub. It is not signed yet. It declares
  everything it needs, so that `apt` installs it. That is little: the program is static and
  calls no other programs, so the only dependencies are the systemd tools that create the user
  and the directory.

Before publishing, the maintainer runs `make test` and the network tests, since no
automatic build does it.

**Library.** `make libbok` builds it for the local system and needs a C compiler. `make android
NDK=...` builds it for the four ABIs of Android with the Android NDK, which has to be
installed separately. After `make vendor`, neither needs network access or git. The same source,
version, Go and NDK give identical files, wherever they are built. The build
checks that the 64-bit libraries are aligned for pages of 16 KB, and adds a file with the
licences of everything they contain. The app builds the library itself, nothing is published
in binary form.

**Releases** are annotated Git tags `vX.Y.Z`. They are not signed. The app pins the full
commit hash, which identifies the source exactly. The version of the interface changes
independently of the version of Bok.

Other systems build from source. On Windows, Bok also needs the `wintun.dll` driver file
and runs only as a console program for now. Windows has no reload signal, so key
rotation there uses `bok ctl reload`.

Bok is published under the MIT licence. The sources of Nebula and the other
dependencies are not part of the repository, but binaries contain them.

## 9. Alternatives considered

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
- **XOR mask from a ciphertext sample**, as in QUIC (RFC 9001, section 5.4). An
  observer can flip chosen header bits in a captured packet, for example to change the
  index. It also depends on every masked packet ending in a random tag. Direct block
  encryption has neither problem at a similar cost.
- **The design of swgp-go** [8], a WireGuard proxy, is the closest relative. Its
  `zero-overhead-2026` mode encrypts the first 16 bytes with AES and seals handshakes
  with a timestamp (15 seconds tolerance) and a nonce cache. Bok differs in sealing
  the complete handshake, because Nebula's handshake header is constant, and in the
  destination check, the start check and separate keys per use.
- **Enrolment server.** More convenient, but it would be a service that answers on the
  network, and the CA key or a part of its power would have to be online.
- **Shorter codes.** 60 bits without a slow hash are within reach of an adversary with large
  resources, and 20 characters are tiresome on the telephone.
- **Compressed replies.** They would save about a sixth for a typical configuration (962
  instead of 1150 characters). In return, foreign data would be decompressed, there would be
  several valid encodings, and the length would depend on the content of secrets.

## 10. Verification

The design was first tested with a throwaway prototype, as real processes in network
namespaces: a lighthouse, two nodes, a relay and an attacker. The table shows these results.
The finished program is tested by an independent suite in `test/`, which was written from
the documents alone and has its own implementation of the wire formats. It repeats all of
these tests and adds others, for example IPv6, several routines, a full nonce cache, a flood,
the strict configuration, the control socket, the library, the enrolment and the invitations. All
its 235 tests pass, three more measure the speed. See `test/README.md`.

| Tested | Result |
|---|---|
| Observer, about 1900 packets each | Every packet of plain Nebula recognised. With Bok: no header, certificate name, one-byte packet or repeated block, also when comparing both legs of a relay |
| Direct and relayed tunnels, relayed handshake | Work, race detector clean |
| Replay of all captured packets to the running receiver | No reply. Weak evidence, since plain Nebula sends only one |
| Captured packets with a flipped header bit, random packets, captured header with random body | No reply. Plain Nebula answers the first two |
| Replay of about 115 packets to another node | 1 reply (to the handshake) without `public_addrs`, none with it. Plain Nebula: 127 |
| Error reply of one node used against another node's tunnel | Tunnel not disturbed, also if the first node lists a private address that the other node uses |
| Replay directly after a restart | No reply if clocks agree. 1 reply if the sender's clock is 60 s ahead |
| Node started with a clock 60 s wrong, corrected afterwards | No reply to replayed packets, peers connect |
| Replay of 17 captured packets to a dead peer, to another node without `public_addrs` | 15 replies, one per handshake copy. None when repeated |
| Replay after the clock was set back | No reply for a step of 5 s on a node that has been running for a while. 1 reply per handshake copy for a large step after the nonces had expired, and for any step shortly after a start |
| Two nodes with `public_addrs`, packets replayed to the other one | No reply |
| Crash recovery | See section 5.6 |
| Key rotation by reload, under traffic | No loss, longest gap 0.06 s |
| New handshakes while nodes have different rotation stages | Work in all three passes |
| Address change of a node | Tunnel continues |
| Clock wrong by 100 s / 300 s | Works, but a peer that is behind can only connect once the start check has passed, here after 101 to 105 s / does not connect, counted |
| Plain Nebula against Bok | No tunnel, no reply to the plain node |
| Socket hook not set | Program stops with an error |
| Codec fuzzing, 8 seconds | No failure |
| Nebula's own unit and end-to-end tests on the patched source | Pass |
| Builds for Windows, macOS, FreeBSD, 32-bit ARM | Compile, not run |
| Debian package, built offline | Builds (6.8 MB for amd64). The generated scripts create user and directory in the right order and restart a running service on upgrade. The program itself runs with no capability except `CAP_NET_ADMIN` |

The observer, relay and replay tests were repeated with four routines, with the same
result.

The Debian package was installed, upgraded, removed and purged under systemd in an isolated
Debian 13 system.

**First field test**, 2026-12-30, about half an hour, IPv4. Three nodes: a lighthouse and relay with a
public address in a data centre, and two nodes behind different home routers with NAT, one of
them with an ARM processor. The Debian package ran on two of them. The third ran in an isolated
network, with a helper program that passed its packets to the real one.

| Tested | Result |
|---|---|
| Direct tunnel to the lighthouse | 250 pings, none lost, the same latency as without a VPN |
| 30 MB by TCP over this tunnel | 6.3 to 7.5 s, without a VPN 6.0 s |
| Restart of the lighthouse | 1 of 150 pings lost |
| Tunnel between the two routers through the relay | 1 of 1500 pings lost |
| The same directly, through both routers | 1500 pings, none lost |
| 7 packets without the key from outside: random data, imitations of Nebula and WireGuard | No answer |

In two shorter runs of 20 and 40 pings, one was lost each time. The reason is not known.

The test confirmed that nodes offer the addresses of other VPNs on the same computer to each other, as
in plain Nebula. bok-config(5) describes the setting against it.

**Not tested:** operation over days, filters whose behaviour is known, NAT64 gateways, IPv6 on
the Internet, a suspended computer, operation on Windows, macOS and BSD, the
speed on ARM hardware, more than five nodes, and whether the padding and junk defaults are
good choices. The library is tested here on Linux only.

**Reported by the developers of the app**, not repeated here: the library builds for all four ABIs of
Android, and two builds in different directories are identical. In the emulator, the app joins a
network with a request and with an invitation from a file, and renews an expired one. On a tablet, the
app 1.3.0 passed all tests that run inside the app, joined a network and took over an update.
No results yet: a whole night of real sleep, mobile data, and a device with a 32-bit system.

### Required tests

The permanent test suite must contain at least:

- unit tests for each transformation, including wrong keys, size limits and changed bits
- fuzz tests of the receive path with random input. No panic, no unbounded allocation
- real nodes that exchange data directly and through a relay, with a check of the
  captured packets for headers, certificate names, repeated blocks and fixed sizes
- all attacks from the table above
- Bok against plain Nebula in both directions: a clean failure, no hang
- key rotation, restart, address change and wrong clocks
- throughput and latency compared with plain Nebula
- the library, loaded into a foreign process on Linux: every function, 20 starts and stops
  without lost descriptors or goroutines, a failed start at every stage, a stop during the
  start, a tun descriptor that is blocking, invalid or not a tun device, a log that is closed,
  full or not read, and a search of all results and logs for planted keys
- every value from section 5.9 that ends a node: refused at the start, and survived in a
  reload
- the enrolment with an independent second implementation of the formats: each side opens
  what the other has created
- messages that contain more than a request: neither a code nor a shell command in them has an
  effect
- all attacks of section 7.2 for certificates of both versions: replaced, exchanged,
  repeated, forwarded, truncated and changed requests and replies, and signatures used for
  the wrong purpose
- `bok enroll` as a program in a terminal: right and wrong code, CA key with a passphrase,
  existing files, a template with a secret, a reply without a new certificate
- a phone enrolled with the library connects to a real lighthouse, before and after a
  renewal
- a change of the CA and the loss of a phone by the steps of section 7.2. A block list entry
  closes the tunnel
- invitations: the attacks of section 7.3, the codes read back from the terminal, nothing secret
  left on the screen or in a file, and a phone that connects with one ([DESIGN.md](DESIGN.md)
  section 14.7)

### Phases

1. **Baseline**, done. Module, patch, makefile, package and program.
2. **Codec**, done. Keys, masked and sealed formats.
3. **Integration**, done. Replay checks, decoys, `recv_error` rule, reload, counters.
4. **Verification**, done. The permanent test suite and reviews for correctness,
   completeness and security.
5. **Field test**. A first short one is done, see above. Longer operation in networks that filter VPN
   traffic is next. The results decide when a TCP/TLS carrier is needed.
6. **Library** for the Android app, done: shared code, interface, build, tests on Linux. The app
   itself is developed elsewhere.
7. **Enrolment** and **invitations**, done, and used by the app.
8. **Automatic renewal** of certificates. For phones in version 1.3.0, together with settings and
   network keys (section 7.7). Computers follow, required, not designed yet (section 7.4).
9. **Names of hosts** on phones, version 1.1.0 (section 7.5).
10. **Groups and large certificates**, version 1.2.0 (section 7.6).
11. **Changes of the network**, version 1.4.0 (sections 7.8 and 7.9).

Nebula's in-memory test network parses packet headers in transit, so it can only run
with a hook that returns the sockets unchanged.

## 11. Decisions

Taken on 2026-12-29, unless another date is given:

1. **Carrier.** UDP only for now. TCP/TLS comes later, so networks that drop
   unknown UDP are not supported for now.
2. **Nebula as a module** instead of a fork, with the patch from section 7.
3. **Strict configuration.** Bok refuses to start if the `bok` section is missing
   or broken.
4. **`recv_error`** is sent only in response to a fresh sealed packet. The reviews
   showed that this is not enough, so section 5.6 adds conditions.
5. **Licence.** MIT.
6. **Binary name.** `bok`.
7. **No option to run without the disguise.** Whoever wants plain Nebula can run Nebula.
8. **Clocks** of all nodes must agree within 120 seconds.
9. **Relayed bodies are encrypted**, at a cost of about 10% of relayed throughput in the
   lab.
10. **SHA-1 repository.** The repository uses Git's usual object names, because SHA-256 is
    still a preview feature on GitHub and some tools do not support it.
11. **No builds on GitHub.** The repository is for the source. Others build their own
    version, and the maintainer publishes a Debian package.
12. **Library in this repository.** The Android app is developed elsewhere and builds the
    library from a pinned commit.
13. **Values that end a node** are refused by program and library. A running node survives a
    reload that contains one.
14. **`CLOCK_BOOTTIME`** measures the uptime on Linux and Android.
15. **The start check stays** for the library as well. Every start is a new node.
16. **Tests on Linux only.** The project neither needs nor downloads an NDK or emulator. The
    developers of the app test on Android.
17. **No new options** in the `bok` section for the library.
18. **Own CA with Curve25519.** Nebula has its own certificate format and supports Curve25519 and
    P-256 only, so an existing X.509 CA cannot issue Bok's certificates. It can vouch for the CA
    of the VPN by signing its file, see the README. Curve25519 is Nebula's default and has the
    smaller keys. Library and enrolment of phones support only this curve.
19. **Enrolment of phones in this repository**, both ends with one implementation. Confirmed
    by the owner on 2026-12-29.
20. **Replies are signed with the CA key.** Confirmed by the owner on 2026-12-29. The key is
    needed for every reply, also for one without a new certificate. The same applies to
    invitations.
21. **No enrolment server.** Confirmed by the owner on 2026-12-29.
22. **Certificates of phones are valid for one year** by default, because a lost phone has to
    stay on the block list until its certificates expire. Confirmed by the owner on 2026-12-30
    for now, until certificates are renewed automatically (decision 24).
23. **Invitations contain the private key of the phone**, which the computer creates. Confirmed by
    the owner on 2026-12-30, because joining with request and reply is too laborious in most
    cases. The request stays available.
24. **Certificates must be renewed automatically**, on phones and computers. Required by the
    owner on 2026-12-30. Solved for phones by decision 30. Computers follow
    (section 7.4).
25. **Bok provides the names of hosts on phones** (section 7.5). Decided by the owner on 2026-12-30:
    the phone holds the list and answers the names in the zone. Everything else, also every name
    without a dot, goes to the general resolution of the phone. Nodes are registered with their
    complete name, such as `nas.bok`.
26. **The zone is `.bok`** by default, a network can set another one. Decided by the owner on
    2026-12-30.
27. **Every member of a network can read the list** with names, addresses and groups of all nodes.
    Confirmed by the owner on 2026-12-30.
28. **Version 1.1.0 provides names on phones only.** Computers with Linux keep the names in
    `/etc/hosts`. Decided by the owner on 2026-12-30.
29. **Version 1.2.0 shows groups and warns about large certificates** (section 7.6). Approved by the
    owner on 2026-12-31.
30. **Version 1.3.0 updates phones automatically** (section 7.7): certificate, settings and network
    keys in one package, made by the administrator and handed out by the lighthouses. Approved by the
    owner on 2026-12-31. It is off by default in both settings. If the settings of an invitation or
    reply allow updates, the app takes them automatically, and the user can change that. Each update
    starts the VPN again. The app shows changed lighthouses or CAs with a line and the date, without a
    notification.
31. **Version 1.4.0 reconnects at once after a change of the network** (section 7.8). Approved by the
    owner on 2027-01-01.
32. **Computers with Linux notice such a change themselves** (section 7.9), switched on by default,
    with a switch in the configuration. Decided by the owner on 2027-01-01.

## 12. Remaining exposure

Accepted for now:

- sizes of tunnel data packets, and the total traffic volume
- a phone with names can be told from one without. Directly after the handshake it sends one or two
  datagrams more than the usual two, at each start. For a new list, 12 to 28 datagrams follow in
  strict turns with 60 nodes, about 310 with 700. A lighthouse of version 1.0.0 gets requests
  without an answer at fixed times: after 0, 1 and 3 seconds, again after 30, 31 and 33, and then
  every 10 minutes. The sizes are random (DESIGN 15.7)
- Nebula's fixed timers: disguised packets still leave at regular intervals
- matching the two legs of a relay by size and timing
- the growing intervals of handshake retries to a peer that does not answer
- recognition by anyone who holds the network key
- one reply per captured handshake copy that is replayed, within the clock tolerance,
  to a node that has not seen it and has no `public_addrs`, typically behind NAT, or
  that lists the same private address as the intended receiver
- the same from a node that restarted within the last two minutes, if the sender's
  clock is ahead of the node's
- the same after a node's clock was set back, for a small step only shortly after a
  start. If the sender's clock is ahead of the node's, a step of a few seconds can be
  enough
- in the three cases above, the node can also send its packets for the copied peer to the
  address of the attacker until the tunnel recovers, 11 seconds in one test. This
  interrupts the tunnel. The attacker receives only encrypted packets
- an active attacker on the path, who can hold back a packet and deliver it first
  from another address. As in plain Nebula, the tunnel then follows to that address
- Nebula's other listeners, such as the lighthouse DNS server, which Bok does not cover
- DNS queries for host names in `static_host_map`, which Nebula repeats every 30 seconds
  by default. Bok logs a warning. Configurations should contain addresses
- on a phone, a network key can be taken from the memory of the app, for example after the
  system was compromised. Go gives no guarantee that secrets are wiped from memory
- unknown faults in Nebula can still end the process of the app
- `bok_status`, like Nebula's own command for pending handshakes, reads them without a lock. If a
  peer with several VPN addresses completes its handshake in the same moment, the read could
  in theory end the process. This has never been observed, and a remedy would need a larger
  patch of Nebula
- a reload that changes the section `firewall` or the networks of the node replaces the firewall
  while other goroutines read it. This is the same in plain Nebula. No effect has been observed.
  A change of only the network keys does not replace the firewall
- names in certificates that look like a secret are hidden in status and log, so that two such
  nodes can look the same there. In the output of `bok ctl`, such a name can also hide what
  follows it. The VPN addresses still differ, a CA must have signed the name, and `bok enroll`
  and `bok invite` refuse to sign one. `bok-cert` does not
- request and reply of an enrolment are recognisable, and the request shows the name and the
  public node key of the phone to whoever carries it. The file of an invitation is recognisable too
- codes that are compared over a channel of the attacker, or not at all
- a reply that is held back, and an old reply that the user accepts in spite of the question
  of the app
- after the loss of a phone, everything it could do until the block list and the new network
  key have reached all nodes
- the CA key is used more often than without the enrolment
- certificates of computers are renewed by hand, and those of phones without automatic updates. If
  this is forgotten, the node drops out of the network when its certificate expires, and Bok gives
  no warning before (section 7.4)
- an invitation that was photographed, recorded or shown to the wrong phone (section 7.3)
- a phone with updates sends one or two more pairs of packets after each start than one without
  (measured), as it does with names. This tells these phones apart, but does not make Bok itself
  easier to recognise
- on a line that lets packets pass in one direction only, two nodes do not reach each other and
  do not use the relay either. Plain Nebula 1.12.0 behaves the same.
  `lighthouse.remote_allow_list` helps, see bok-config(5)
- a filter that cuts each flow to certain networks after some packets makes nodes and lighthouses
  there unusable from this line, except nodes through a relay elsewhere (section 4). Bok keeps its
  port and tries again in the same flow, so it does not recover by itself. `doc/NETWORKS.md` contains
  the remedy
- a node offers all its addresses to the others, also those of other VPNs, unless
  `lighthouse.local_allow_list` forbids it
- if another node of the network answers at an address of a peer, the node blocks this address for
  this peer. The block ends when the node has connected with the peer in another way, for example
  through a relay, and gets its addresses again from a lighthouse. Until then, only a restart of Bok
  helps, a reload does not. This comes from Nebula 1.12.0, whose function `ResetBlockedRemotes` is
  never called. It needs two nodes with the same private address in different LANs, for example in
  two homes. After a visit in the second LAN, the peer cannot be reached in the first one while the
  internet connection is down. A lighthouse in the LAN stays unreachable with internet, too, because
  its address does not come from other lighthouses. Different address ranges in each LAN avoid this.
  The chance is low, so Bok does not change it for now. A later version could lift the block after
  some time or when the network changes

Avoid port 4242 in Bok deployments.

## 13. Sources

1. GFW Report, USENIX Security 2023: <https://gfw.report/publications/usenixsecurity23/en/>
2. GFW Report, USENIX Security 2025:
   <https://gfw.report/publications/usenixsecurity25/data/paper/quic-sni.pdf>
3. FOCI 2026, QUIC filtering in Russia: <https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf>
4. Meduza interview, August 2026 (reported claim):
   <https://meduza.io/feature/2026/08/03/teoreticheski-oni-mogut-zablokirovat-lyuboy-servis-tselikom>
5. OSTP field report, October 2026 (reported claim): <https://github.com/net4people/bbs/issues/673>
6. Iran shutdown analysis, 2025: <https://arxiv.org/html/2507.14183v1>
7. Nebula discussion 1746: <https://github.com/slackhq/nebula/discussions/1746>
8. swgp-go: <https://github.com/database64128/swgp-go>
9. AmneziaWG: <https://github.com/amnezia-vpn/amneziawg-go>
10. RFC 9001: <https://www.rfc-editor.org/rfc/rfc9001.html>
11. Nebula: <https://github.com/slackhq/nebula>
12. Freezing of flows to foreign data centres in Russia, since June 2025 (reported):
    <https://github.com/net4people/bbs/issues/490>
