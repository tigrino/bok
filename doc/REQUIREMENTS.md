# Bok — Requirements

Author: Albert 'Tigr' Zenkoff
Status: Draft
Date: 2026-12-25

## 1. What Bok is

Bok is a DPI-resistant obfuscation wrapper for the Nebula mesh VPN.
It operates at the UDP transport boundary, disguising Nebula's wire
format so that deep packet inspection cannot distinguish Bok traffic
from random UDP or QUIC. The real cryptography (Noise framework,
Curve25519, AES-256-GCM / ChaCha20) stays untouched. If the
obfuscation key leaks, the disguise is lost but the encryption is
not.

The name comes from Bok globules — small, dense dark nebulae that
block the light behind them.

## 2. Problem statement

Nebula's wire protocol has several DPI-visible signatures:

- A fixed 16-byte header with recognizable structure.
- Handshake packets carry a cleartext certificate.
- Relay packets carry an unencrypted inner header.
- NAT punch packets are 0 or 1 byte — trivial to fingerprint.
- `recv_error` replies are recognizable.
- Session establishment follows a predictable first-packet pattern.

These make Nebula trivially blockable by any DPI system that
fingerprints unknown UDP protocols. Environments with active traffic
filtering (national firewalls, enterprise egress filters) block
Nebula on sight.

## 3. Goals

### 3.1 Primary

- Make Bok traffic indistinguishable from random UDP to a passive
  observer examining individual packets.
- Prevent DPI systems from fingerprinting the protocol by header
  structure, packet size, or session establishment pattern.
- Achieve this without modifying Nebula's handshake, routing,
  firewall, or relay logic.
- Operate at AmneziaWG 2.0 level of obfuscation (header masking,
  handshake encryption, punch padding, session-start junk).

### 3.2 Secondary

- Preserve Linux UDP batching (sendmmsg / recvmmsg). Data packets
  must not grow.
- Support the Nebula relay path. Relayed packets must be obfuscated
  end-to-end, including the inner header the relay sees.
- Work on all platforms Nebula supports (Linux, macOS, Windows,
  Android, iOS).
- Keep the wrapper small and auditable. Target: 500–800 lines of Go
  plus tests.

### 3.3 Non-goals (this phase)

- Content padding (AmneziaWG 3.x level). This requires changes
  deeper in Nebula and is deferred.
- Timer randomization (AmneziaWG 3.x level). Same reason.
- Hiding lighthouse polling cadence or packet-size distributions.
  These are traffic-analysis signatures, not content signatures.
- TCP fallback or domain fronting. Out of scope.
- Post-quantum obfuscation. The underlying Nebula Noise handshake
  is the right place for PQ, not the obfuscation layer.

## 4. Threat model

### 4.1 Adversary capabilities

- Passive: inspects packet headers, lengths, and byte patterns in
  real time. Can fingerprint known protocols by header structure.
- Active (limited): can block traffic matching a known signature.
  Can probe endpoints with crafted packets and observe responses.
- Cannot break the underlying Noise encryption.
- Cannot compromise endpoints to extract the obfuscation key
  (if they can, the disguise is moot but encryption holds).

### 4.2 What Bok defends against

- Protocol identification by header byte patterns.
- Fingerprinting by fixed packet sizes (punch, handshake).
- Fingerprinting by cleartext fields (certificates in handshake,
  inner headers in relay packets).
- Active probing that sends known Nebula packet formats and
  observes whether the endpoint responds in kind.

### 4.3 What Bok does not defend against

- Traffic analysis (flow timing, volume correlation, endpoint
  pairing). This requires traffic shaping, not obfuscation.
- Endpoint compromise. If an attacker has the obfuscation key,
  they can de-obfuscate (but not decrypt) traffic.
- Blocking all UDP. If the network blocks UDP entirely, Bok
  cannot help (and neither can Nebula or WireGuard).

## 5. Design constraints

### 5.1 Wrapper boundary

All Nebula traffic passes through a single Go interface
(`udp.Conn`), created at one place. The obfuscation wrapper
replaces this interface, transforming packets on send and receive.
No changes to the handshake, routing, firewall, or relay code.

### 5.2 Shared obfuscation key

All nodes in a Bok network share one symmetric obfuscation key,
distributed via configuration. This key is used only for
obfuscation (header masking, handshake encryption), never for
the actual tunnel encryption. Compromise of this key reveals the
disguise but not the plaintext.

The key must be the same on all peers. Rotation requires pushing a
new key to all nodes and restarting — same operational model as
AmneziaWG's obfuscation parameters.

### 5.3 No packet growth for data

Data packets (post-handshake) must not grow. The header is masked
in place using a keystream derived from the packet's own ciphertext,
as QUIC does. This preserves MTU and Linux sendmmsg batching.

Handshake packets may grow (they are encrypted under the shared key
and padded). The padding must respect the minimum expected path MTU.

### 5.4 Relay awareness

Nebula relay packets carry an unencrypted inner header visible to
the relay node. This header must also be masked. The relay node
itself must be a Bok node (it needs the obfuscation key to unmask
the outer header, route, and re-mask).

### 5.5 Backward compatibility

Bok nodes cannot communicate with plain Nebula nodes. The
obfuscation is not negotiated — it is always on when configured.
A mixed network is two separate networks.

## 6. Packet transformations

### 6.1 Data packets

Mask the 16-byte header using a keystream derived from the shared
obfuscation key and the packet's ciphertext (or a portion of it).
The receiver uses the same derivation to unmask. No additional bytes
added.

### 6.2 Handshake packets

Encrypt the entire packet under the shared obfuscation key.
Add random-length padding (within a configured range) to prevent
length fingerprinting. The receiver decrypts, strips padding, and
processes the plaintext Nebula handshake normally.

Maximum padded size must stay below the minimum expected path MTU
(suggest: configurable, default 1400 bytes).

### 6.3 NAT punch packets

Replace 0- and 1-byte punch packets with random-length random data
(suggest: 32–256 bytes). The receiver identifies these by failing
to unmask a valid header, and drops them. The punch effect (NAT
pinhole creation) depends only on the UDP datagram existing, not
its content.

### 6.4 Session start

Before the first real handshake packet, send a configurable number
of junk packets (random length, random content) to disguise the
"first packet is always a handshake" pattern. Similar to
AmneziaWG's Jc (junk count) and S1/S2 parameters.

### 6.5 recv_error

Set `listen.send_recv_error: never` in the Nebula config. This is
an existing Nebula option. No wrapper work needed.

### 6.6 Relay inner header

Apply the same header masking to the inner header of relay packets.
The relay node unmasked the outer header to route; it also unmasks
the inner to verify it, then re-masks both for the next hop.

## 7. Configuration

Minimal additions to the Nebula YAML config:

```yaml
bok:
  enabled: true
  key: "<base64-encoded 256-bit shared obfuscation key>"
  handshake_padding_min: 64
  handshake_padding_max: 256
  junk_count_min: 2
  junk_count_max: 5
  junk_size_min: 32
  junk_size_max: 256
```

All fields except `enabled` and `key` have sensible defaults.
When `bok.enabled` is false (or the section is absent), the wrapper
is a passthrough and Nebula behaves normally.

## 8. Operational requirements

### 8.1 Key generation

Provide a CLI command (`bok keygen` or `nebula keygen --bok`) that
generates a random 256-bit key and prints it in the config format.

### 8.2 Key rotation

Key rotation requires updating the config on all nodes and
restarting. There is no in-band rekeying. This is acceptable:
the obfuscation key is a network-wide parameter that changes rarely.

### 8.3 Monitoring

The wrapper should expose counters (packets masked/unmasked, junk
sent/received/dropped, unmask failures) via the existing Nebula
metrics or stats interface.

### 8.4 Logging

Unmask failures (packets that don't decode to a valid Nebula header
after unmasking) should be counted but not logged per-packet (DoS
vector). A rate-limited log line is acceptable.

## 9. Testing requirements

- Unit tests for each transformation (mask/unmask roundtrip, padding
  bounds, junk generation/detection).
- Integration test: two Bok nodes establish a tunnel and exchange
  data. Verify the wire captures contain no recognizable Nebula
  headers.
- Relay test: force relay mode, verify the relayed wire format is
  indistinguishable from direct traffic.
- Interop negative test: a plain Nebula node cannot communicate
  with a Bok node (and vice versa). Verify clean failure, not hang.
- Performance test: measure throughput and latency overhead of the
  wrapper vs plain Nebula. Target: < 5% throughput loss on a modern
  CPU.
- Fuzz test: feed random bytes to the unmask path. Must not panic
  or allocate unboundedly.

## 10. Deliverables

1. Go package implementing the `udp.Conn` wrapper.
2. Configuration schema additions to Nebula YAML.
3. `bok keygen` CLI command.
4. Unit, integration, relay, interop, and fuzz tests.
5. Documentation: threat model, configuration reference, key
   rotation procedure.

## 11. Upstream and licensing

Nebula is MIT-licensed. Bok is a fork. The MIT notice must be
preserved for all Nebula code. Bok's own additions may carry any
license.

The wrapper is designed to minimize merge conflicts with upstream
Nebula releases. It touches one interface boundary and adds files;
it does not modify existing Nebula source files beyond the
`udp.Conn` injection point.

## 12. Future work (not in scope)

- Content padding (AmneziaWG 3.x level) — requires deeper changes
  to Nebula's send path to pad inside the encryption envelope.
- Timer randomization — requires changes to the lighthouse polling
  and keepalive intervals.
- QUIC masquerade — make Bok traffic look like QUIC rather than
  random UDP. Requires implementing enough of the QUIC wire format
  to pass shallow inspection.
- Mobile client — a dedicated Bok Android/iOS app. Depends on
  Nebula's mobile story maturing or building a native client.
- Pluggable transports — allow swapping the obfuscation scheme
  without changing the core. Deferred because one good scheme
  maintained in-tree is better than a plugin interface nobody audits.
