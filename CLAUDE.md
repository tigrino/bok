# Bok

Bok is an obfuscation layer for the [Nebula](https://github.com/slackhq/nebula)
mesh VPN. It sits between Nebula and the UDP socket and disguises every datagram
so that packet inspection cannot recognise Nebula by content. Nebula's own
encryption is not changed. Losing the obfuscation key exposes the disguise, not
the traffic.

Language: Go. Nebula is used as a pinned Go module, not as a fork. A small patch
adds the hook that lets Bok wrap the UDP socket. The program is called `bok`.
Licence: MIT.

**Status:** architecture reviewed, no code yet. The decisions are in section 11 of
`doc/ARCHITECTURE.md`. Implementation starts only when the owner says so.
UDP only for now, a TCP/TLS carrier comes later.

## This repository is public

Commit public information only. Never commit:

- keys, certificates, tokens or real configuration files
- real host names, IP addresses, network names or deployment details
- packet captures
- local paths or personal notes

In examples use documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32) and `example.com`. Review `git diff --cached`
before each commit. `.gitignore` is a safety net, not a check.

## File map

Keep this map current: update it in the same change that adds, moves, renames or
removes a file.

| Path | Content |
|---|---|
| `CLAUDE.md` | Project description, rules, file map |
| `LICENSE` | MIT licence |
| `.gitignore` | Excludes keys, captures, local files and build output |
| `doc/REQUIREMENTS.md` | Goals, threat model, original requirements |
| `doc/ARCHITECTURE.md` | Nebula findings, design, phases, decisions |

Planned, not present yet: `cmd/bok/`, `internal/codec/`, `internal/transport/`,
`patches/`, `test/`, `debian/`, `Makefile` (see section 7 of the architecture document).

## Rules

- All documentation goes into `doc/`.
- If the requirements and the architecture disagree, the architecture document
  must list the difference in section 9.
- Never edit Nebula source directly. Changes to it go into `patches/`, stay as
  small as possible and are listed in section 6 of the architecture document.
- `vendor/` is generated. Do not commit it.
- Bok must refuse to start if the `bok` configuration section is missing or broken.
- No builds on GitHub: no workflows, no actions. Everything builds locally with `make`.
- Binary releases must include the licence notices of Nebula and the other
  dependencies.

## Facts that are easy to get wrong

- Relay packets are authenticated, not encrypted. The inner header, and all of a
  relayed handshake, is cleartext after byte 16. The body is identical on both legs
  unless Bok encrypts it.
- Handshake headers are constant. Never encrypt them with the masked (single AES
  block) format, always seal them.
- Nebula sends `recv_error` before authenticating anything. The conditions under which
  Bok lets it out are in section 4.6. Loosening them lets an attacker close tunnels.
- `cipher.NewCTR` allocates per packet and halves relayed throughput.
- Nebula resends handshake buffers. Never modify them in place.
- Data packet slices have no spare capacity. Never append to them.
- On Linux the UDP statistics code panics if it is given a wrapped socket.
