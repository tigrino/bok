# Map

Keep this map current: update it in the same change that adds, moves, renames or
removes a file or section.

## Files

| Path | Content |
|---|---|
| `README.md` | What Bok is, how it works, building, installation, configuration, rules for contributions |
| `doc/ARCHITECTURE.md` | Goals, threat model, Nebula analysis, design, tests, phases, decisions |
| `doc/DESIGN.md` | Implementation: packages, signatures, exact formats, test vectors, errors, messages, commands, counters, definition of done |
| `doc/EXPERIMENT.md`, `doc/experiment/` | **Read first: this branch is experimental.** State, known defects, review |
| `doc/NETWORKS.md` | How nodes find each other: lighthouses, relays, NAT, devices on the move, a LAN without the Internet, filters |
| `cmd/bok/` | The `bok` program |
| `cmd/libbok/` | The library for apps: C interface and header |
| `internal/node/` | Start, reload, stop, changes of the network, shared by program and library |
| `internal/libbok/` | The library without its C interface |
| `internal/enroll/` | Enrolment, invitation and updates of phones: formats, codes, checks for both ends |
| `internal/names/` | Names of hosts: lists of certificates, rules, messages, also those for updates |
| `internal/resolver/` | DNS queries of a phone: packets, answers, socket to the app |
| `internal/codec/` | Wire formats and keys |
| `internal/transport/` | Socket wrapper, replay cache, decoys, counters |
| `internal/config/` | The sections `bok`, `bok_names` and `bok_updates`, and the key file |
| `patches/` | Patch for Nebula |
| `test/` | Independent tests, see `test/README.md` |
| `debian/` | Debian package |
| `doc/man/`, `doc/examples/` | Manual pages, example configurations |
| `doc/icon.svg` | Icon, shown in `README.md` |
| `Makefile`, `build-tools/` | Build, tests, package |
| `go.mod`, `go.sum` | Dependencies |
| `LICENSE` | MIT licence |
| `.gitignore` | Excludes keys, captures, local files and build output |

## Where to find what

Section numbers refer to `doc/ARCHITECTURE.md`. Its rules are implemented as described in
`doc/DESIGN.md`, whose section 10 links the two.

| Question | Place |
|---|---|
| What may be committed, where changes belong | `README.md`, Contributing |
| Goals, threat model, scope | section 2 |
| Nebula's packets | section 3 |
| How filters work, evidence | section 4 |
| Wire formats, receiving | sections 5.2 to 5.5 |
| Replay protection, `recv_error`, clocks | section 5.6 |
| Decoys and punches | section 5.7 |
| Keys, configuration, counters, MTU | sections 5.8 to 5.11 |
| Buffers, concurrency, performance | section 6 |
| Nebula module, patch, `bok` program | section 7 |
| Library for the Android app | section 7.1, `doc/DESIGN.md` sections 1.5, 1.6, 6.3 and 12 |
| Enrolment of phones, change of the CA, lost phone | section 7.2, `doc/DESIGN.md` section 13, `README.md`, Adding a phone |
| Invitations with QR codes or an encrypted file | section 7.3, `doc/DESIGN.md` section 14 |
| Automatic renewal of certificates, open for computers | section 7.4 |
| Automatic updates of phones: certificate, settings, network keys, since version 1.3.0 | section 7.7, `doc/DESIGN.md` section 17, `README.md`, Updating phones automatically |
| Reconnecting after a change of the network, since version 1.4.0 | section 7.8, `doc/DESIGN.md` section 18, `doc/NETWORKS.md`, Notebooks and phones |
| Noticing such a change on Linux, `bok.watch_network`, since version 1.4.0 | section 7.9, `doc/DESIGN.md` section 19 |
| Names of hosts on phones, since version 1.1.0 | section 7.5, `doc/DESIGN.md` section 15 |
| Groups in results, warnings about missing groups and large certificates, since version 1.2.0 | section 7.6, `doc/DESIGN.md` section 16, `README.md`, Number of groups |
| Who reaches whom, lighthouse at home, no Internet, networks that filter UDP | `doc/NETWORKS.md` |
| Repository layout, build, Debian package | section 8 |
| Alternatives that were rejected | section 9 |
| Test results, required tests, phases | section 10 |
| Decisions | section 11 |
| Known gaps | section 12 |
| Sources | section 13 |
