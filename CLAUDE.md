# Map

Keep this map current: update it in the same change that adds, moves, renames or
removes a file or section.

## Files

| Path | Content |
|---|---|
| `README.md` | What Bok is, how it works, building, installation, configuration, rules for contributions |
| `doc/ARCHITECTURE.md` | Goals, threat model, Nebula analysis, design, tests, phases, decisions |
| `LICENSE` | MIT licence |
| `.gitignore` | Excludes keys, captures, local files and build output |

Planned files are listed in section 8 of `doc/ARCHITECTURE.md`.

## Where to find what

Section numbers refer to `doc/ARCHITECTURE.md`.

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
| Repository layout, build, Debian package | section 8 |
| Alternatives that were rejected | section 9 |
| Test results, required tests, phases | section 10 |
| Decisions | section 11 |
| Known gaps | section 12 |
| Sources | section 13 |
