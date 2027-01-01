# Network tests

These tests run the real programs `bok` and `bok-cert` and the library `libbok.so` in isolated
networks: a lighthouse, nodes, a relay and an attacker. They were written from the documents in
`doc/` and share no code with the product. The wire formats, for example, are implemented a
second time in `net/lib/wire.py`, with OpenSSL's libcrypto instead of Go's cryptography. For the
names of hosts, `net/lib/peer.py` is a node of its own with Nebula's handshake, which sends through a
real tunnel what no real node would send.

## Running

```
make test-net                        builds, then runs everything except the speed tests
test/net/run --list                  all tests with their expected duration
test/net/run attack                  one group
test/net/run 'inject.recv*' cli.status      tests by name or pattern
test/net/run --perf                  speed compared with plain Nebula, on an idle machine
test/net/run --repeat 20 behave.clean_stop  search for rare failures
```

No root is needed. The tests create user, network, mount and process namespaces, which
Debian allows ordinary users by default. They touch neither the interfaces nor the files of
the host, and all processes of a test end with it.

The library is loaded by a process of its own (`net/lib/libhost.py`), as an app would do it,
and gets a real tun device. The build tests work on copies of the source and need `vendor/`.

Needed are Linux on amd64 or arm64, Python 3.12 or newer, Go (for plain Nebula, which is built
from the module in `go.mod`), and the packages `iproute2`, `iputils-ping`, `libssl3`,
`openssh-client` and `util-linux`, for the library also `gcc`, `g++` and `binutils`.
`/dev/net/tun` must be usable by everyone, as usual.

The complete run takes about five minutes, because three tests must wait until nonces
expire. `-j` sets how much runs at the same time.

The tests of the groups `enroll`, `invite` and `names` are skipped as long as program or library have
no enrolment, no invitations or no names of hosts. Those in `test_names.py` (step 1 of D 15.16) look
for the section `bok_names` in the program and for the field `names` of `bok_check` in the library.
Those in `test_names_node.py` (step 2) need `"names": 1` in `bok_version`.

The suite has a phone of its own (`net/lib/model_phone.py`), made from the same documents. It can
take the place of the library, to try the tests of step 2 without it:

```
test/net/run --libbok test/net/lib/model_phone.py names.lookups names.fetching
```

Some tests need Bok 1.0.0, 1.1.0 and 1.2.0. They are built once from the tags `v1.0.0`, `v1.1.0` and `v1.2.0` into
`previous`, `release-1.1.0` and `release-1.2.0` in `build/test-net`. Without the tags these tests are skipped.

Most tests of the groups `groups` and `size` fail with 1.1.0, because they are about functions of 1.2.0.
Most tests of `rebind` and `watch` fail with 1.3.0, with pauses of 9 to 23 seconds, because they are about functions
of 1.4.0. Those about ways that still work, servers, start, stop and reload pass there.

The exit code is 0 only if every test passed. A skipped test counts as a failure unless
`--allow-skip` is given. The files of failed tests stay in `build/test-net/work/TEST/`:
`test.out` with all failed checks, and the log and configuration of each node. `--keep`
keeps those of passed tests too, `-v` shows measured values. For a library with the race
detector, build it as in the makefile with two changes: add `-race`, and add
`-Wl,-Ttext-segment=0x2000000000` to `-extldflags`. The detector only supports low addresses, and
without this option Python cannot load the library. `--bok` tests another program,
for example one that was built with the race detector. Every log is searched for panics and
for data races. A race in which only Nebula's code takes part is shown, but is no failure.

## Groups

| Group | Covers |
|---|---|
| `wire` | the suite's own codec against the published vectors |
| `conform` | captured traffic of real nodes: every datagram is decoded and every field checked, and the same traffic is examined without the key |
| `inject` | datagrams built by the suite and sent to a node, with exact counters and replies |
| `attack` | replayed, changed and invented packets |
| `behave` | recovery, key rotation, address changes, clocks, floods, long run |
| `config` | the `bok` section and the key file, all error messages |
| `cli` | command line, control client, status, start and end |
| `reload` | changes to a running node |
| `lib` | the library: every function, `bok_check`, states, descriptors, reloads, log, secrets, and the wire checks for its traffic |
| `build` | `make libbok` and `make android` with an imitated NDK, builds without a C compiler |
| `enroll` | enrolment of phones: `bok enroll`, `bok_enroll_request` and `bok_enroll_open`, each against the suite's own implementation in `net/lib/enroll.py`, and both together with real nodes |
| `invite` | invitations of phones: `bok invite` and `bok_invite_open`, each against the suite's own implementation in `net/lib/enroll.py`. The QR codes are read back from a pseudo terminal (`net/lib/screen.py`) |
| `names` | names of hosts: the section `bok_names`, the list of a lighthouse, `bok ctl bok-names`, the warnings of `bok invite` and `bok enroll`, `bok_check` and `bok_names`, and on a phone fetching, lookups, the socket to the app and its descriptor. Each against the suite's own implementation in `net/lib/names.py`, `lookup.py` and `phone.py` |
| `groups` | groups of certificates in `bok_check`, `bok_names` and `bok ctl bok-names -json`, that the firewall uses the real ones, the warning about a phone without groups, the order of all warnings, and that all other output is that of 1.1.0 |
| `size` | large certificates: the size of the first packets, calculated a second time in `net/lib/size.py` and compared with the capture, the warning in every place, what `bok-cert sign` refuses, and which sizes connect if fragments are dropped or with the default receive buffer |
| `topology` | lighthouses on the Internet and one at home behind a NAT router: who finds whom, the second process as lighthouse for the LAN, lists of different length, and what works without the Internet. The network with its routers is in `net/lib/home.py` |
| `updates` | automatic updates: `bok update`, the directory, answers and report of a lighthouse, the questions, checks and functions of the library, and everything together with two lighthouses and several phones. Each against the suite's own implementation in `net/lib/updates.py`, which prints its vectors when it is started |
| `rebind` | `bok_rebind` after a change of the network: a phone leaves a LAN and comes home, with a relay, with port forwards, with older peers, several calls, calls without a network, and calls during start, stop and reload |
| `watch` | the program notices changes by itself: a notebook leaves, comes home and changes the interface, `bok.watch_network`, and servers on which much changes that leads to no peer |
| `docs` | the instructions in the main README and `doc/examples`, read from there and followed |
| `perf` | speed, only with `--perf` |
| `self` | shows that the checks can fail |

After each test, all logs and outputs are searched for the network keys, the derived keys
and Nebula's private keys, in raw, hexadecimal, base64 and Go notation.

## Limits

The tests judge measured values by these limits, which the project has confirmed:

| Value | Limit |
|---|---|
| Interruption after a crash, with a routable public address | 13 s |
| Interruption after a crash, without one | 22 s |
| Growth of memory during a flood of foreign packets | 40 MiB |
| Growth of memory with a full replay cache | 160 MiB |
| Memory of a node with the largest accepted values | 200 MiB |
| Library, 15 more starts and stops | 4 threads, 15 MiB |
| Library, end of a node, and a call while the log is blocked | 2 s |
| Change of the network with `bok_rebind`, up to the first reply | 3 s |
| The same noticed by the program, from the moment at which the network can be used | 5 s |
| Time without a reply after that, observed for 65 s | 1 s |
| Lost pings if the old way still works | 1 |
| Change of the network without help | 24 s, as 1.3.0 |
| Ten calls of `bok_rebind` within a second, for each peer in use | 3 handshakes, 40 packets |
| The same for a peer without data for 60 s | none |
| Duration of `bok_rebind` | 0.5 s |
| More than 1000 events on a server | no handshake, 1 s of CPU time, 20 lines in the log |
| Loss of throughput, direct | 5% (A 2.2) |
| Loss of throughput, through a relay | 30% |
| Loss of throughput with names, compared with 1.0.0 | 2% (D 15.14) |
| Additional latency | 60 microseconds |

## Wrong clocks

`net/lib/clock.py` starts the unmodified program with a wall clock that is wrong by any
amount and can be changed while it runs. Go reads the clock without a system call, through a
library that the kernel provides (vDSO). The launcher hides that library, and a seccomp
filter passes the resulting system calls to the launcher, which answers them. The monotonic
clock remains the real one, as with a wrong clock on a real computer.

The same launcher can move `CLOCK_BOOTTIME`. If it moves together with the wall clock of all
nodes, this looks to them as if the whole network had slept.

## System calls

`net/lib/trace.py` records files, sockets, listeners and closed descriptors of a process through
a seccomp filter. It shows that the library closes a descriptor exactly once, opens no listener
and no file that a configuration names. It can also delay single calls. The states "starting"
and "stopping" then last long enough to test every function in them.

## Checks that can fail

- A program or library with an intended fault shows whether a test notices it: `--bok` and
  `--libbok` accept any file.
- The group `self` runs the observer and the attacks against plain Nebula and expects them
  to find it. It also feeds damaged datagrams and uneven distributions to the checks.
- Most tests state preconditions, such as a minimum number of captured handshakes, and fail
  if these are not met.

## Requirements

A is `doc/ARCHITECTURE.md`, D is `doc/DESIGN.md`.

| Requirement | Tests |
|---|---|
| Content looks random, no header, name, repeated block (A 2.2, 5.3, 5.4) | `conform.direct`, `conform.ipv6`, `conform.routines`, `conform.offloads`, `behave.long_run`. Control: `self.observer_direct` |
| Relayed packets look like direct ones, legs cannot be matched by content (A 2.2, 5.3) | `conform.relayed`, `conform.ipv6_relayed`, `conform.routines_relayed`, `conform.offloads_relayed`. Control: `self.observer_relay` |
| Fields, destination, time, zero padding, size limits (D 2.3 to 2.6) | all of `conform`. Control: `self.datagram_checks` |
| Test vectors (D 2.7) | `wire.vectors`, `wire.codec`, `wire.key_text` |
| Even padding, decoy sizes and counts, copies differ (D 2.6, 3.8) | `conform.distributions`, `conform.other_settings`. Control: `self.statistics` |
| Decoys before a first handshake, pause of 30 s (A 5.7, D 3.8) | `conform.burst_interval`, `conform.direct` |
| Large certificates and packets (A 5.11, D 3.5) | `conform.large_handshake`, `behave.mtu_sweep`, `behave.jumbo` |
| Receiving, one counter per datagram (D 3.5, 3.9) | `inject.foreign`, `inject.malformed`, `inject.accepted`, `inject.ipv6`, `inject.dual_stack` |
| Time and start check (D 3.6) | `inject.time_check`, `inject.time_limits` |
| Destination and `public_addrs` (A 5.6, D 2.5) | `inject.destination`, `behave.missing_public_address`, `behave.full_mesh` |
| Nonces, expiry, full cache (D 3.7) | `inject.replay`, `inject.time_limits`, `behave.full_replay_cache`, `behave.long_run` |
| State shared by all routines (D 3.2) | `inject.routines`, `attack.routines`, `conform.routines` |
| `recv_error` rule and routable addresses (A 5.6, D 3.7) | `inject.recv_error_sent`, `inject.recv_error_held`, `inject.routable` |
| Replay to the same node (A 10) | `attack.replay_same_node`, `attack.relay` |
| Replay to another node, with and without `public_addrs` (A 10, 12) | `attack.replay_other_node`, `attack.replay_other_node_unprotected`, `attack.replay_dead_peer` |
| Replay after a restart, clocks equal or different (A 10, 12) | `attack.replay_after_restart`, `attack.replay_after_restart_sender_ahead`, `attack.start_clock_behind`, `attack.start_clock_ahead` |
| Replay after a clock step (A 10, 12) | `attack.clock_step_back`, `attack.clock_step_back_after_restart`, `attack.clock_step_back_after_expiry` |
| Changed headers, spliced bodies, random packets (A 10) | `attack.modified`. Control for the attacks: `self.attacks` |
| Errors of one node used against another tunnel, shared private address (A 5.6, 10) | `attack.foreign_recv_error`, `attack.foreign_recv_error_shared_address`, `attack.foreign_recv_error_unprotected`. Control: `self.foreign_recv_error` |
| Recovery after a crash (A 5.6) | `behave.crash_public`, `behave.crash_public_other_phase`, `behave.crash_private`. Control: `self.recovery` |
| Clean end and restart (D 3.1, 5.1) | `behave.clean_stop`, `behave.repeated_restarts`, `cli.early_signal`, `inject.sigint` |
| Key rotation (A 5.8) | `behave.rotation`, `behave.rotation_relayed`, `behave.rotation_new_handshakes`, `behave.rotation_offline_node`, `inject.several_keys` |
| Address change (A 10) | `behave.address_change` |
| Bok and plain Nebula do not connect, both directions (A 2.4, 10) | `behave.plain_nebula`, `behave.plain_nebula_lighthouse` |
| Wrong clocks and clock steps (A 5.6, D 3.6) | `behave.clock_100_ahead`, `behave.clock_100_behind`, `behave.clock_300_ahead`, `behave.clock_300_behind`, `behave.clock_steps`. Control: `self.wrong_clock` |
| No data race, no crash (A 6) | every test, with a program built by `go build -race`. Control: `self.race_reports` |
| At most 8 addresses from a DNS reply (D 6.1) | `behave.many_dns_addresses` |
| Flood, bounded memory, limited log (D 3.5, 3.10) | `behave.flood` |
| Configuration (A 5.9, D 4) | `config.section_errors`, `config.option_errors`, `config.relations`, `config.public_addrs`, `config.key_file`, `config.files`, `config.zero_values` |
| No secret in any output, misplaced keys are hidden (D 3.10, 4.4) | `config.misplaced_keys`, `config.bare_keys`, `config.split_keys`, `config.more_forms_of_keys`, `reload.misplaced_keys`, `reload.split_keys`, `lib.split_keys` and the search after every test. Control: `self.secret_search` |
| Certificates, PEM blocks, SSH keys, addresses and names of rules are not changed (D 4.4) | `config.nothing_else_hidden`, `config.more_forms_of_keys`, `cli.certificates`, `behave.names_like_keys` |
| Invalid `stats.path`, control characters in the output (D 5.9) | `config.stats_path`, `reload.stats_path`, `cli.control_characters`. Control: `self.stats_path` |
| `-test` and warnings (D 5.3, 5.7) | `config.test_mode`, `config.warnings`, `reload.warnings_repeat` |
| Command line and exit codes (D 5.1) | `cli.arguments`, `cli.keygen`, `cli.exit_codes`, `cli.version_command` |
| Default paths and control socket (D 5.2, 5.5) | `cli.default_paths`, `cli.default_socket`, `cli.control_client` |
| `bok-status`, also through SSH, exported counters (D 3.9, 5.6) | `cli.status`, `cli.ssh`, `cli.prometheus` |
| Setup, examples and key change as documented for users | `docs.readme`, `docs.examples` |
| Automatic updates as documented for users | `docs.automatic_updates` |
| Reload (A 5.9, D 5.4) | `reload.refused`, `reload.rest_applies`, `reload.settings`, `reload.port_change`, `reload.under_traffic` |
| Capabilities, systemd, static programs (A 8, D 5.8, 6.2) | `cli.capabilities`, `cli.systemd`, `cli.static_binary` |
| Values that would end a node, program (D 5.9) | `config.refused_values`, `reload.refused_values`, `reload.activated_values`, `reload.largest_values`. Control: `self.refused_values` |
| The same in the library | `lib.check_values`, `lib.reload_refused`, `lib.failed_starts` |
| Private keys are hidden as a whole (D 4.4) | `config.private_keys`, `lib.secrets` |
| Sleep (A 5.6, D 3.6) | `behave.sleep`, `behave.sleep_start_check`, `lib.sleep`. Control: `self.simulated_sleep` |
| Library: header, versions, generated keys (D 12.1 to 12.3) | `lib.c_program`, `lib.version`, `lib.generate` |
| Library: `bok_check` (D 12.3, 12.6, 12.7) | `lib.check_valid`, `lib.check_versions`, `lib.check_codes`, `lib.check_sections`, `lib.merge_keys`, `lib.size_limits`, `lib.text_limits`, `lib.value_limits`, `lib.long_errors`, `lib.isolated`, `lib.no_dns_queries`, `lib.imported`, `lib.check_beside_node` |
| Library: status and peers (D 12.3) | `lib.status`, `lib.peers` |
| Library: states, results of `bok_wait` (D 12.4) | `lib.states`, `lib.ends_itself`, `lib.stop_during_start`, `lib.concurrent`, `lib.overlapping_runs`, `lib.reload_at_the_end` |
| Library: descriptors (D 12.5) | `lib.failed_starts`, `lib.states`, `lib.repeated` |
| Library: reload, change of the network | `lib.reload_keys`, `lib.reload_refused`, `lib.reload_applies`, `lib.address_change` |
| Library: no listener, no files (D 12.7) | `lib.no_files_no_listeners`. Control: `self.trace` |
| Library: log, signals (D 12.8, 12.9) | `lib.log_file`, `lib.log_unread_pipe`, `lib.log_closed`, `lib.log_full_disk`, `lib.log_after_end`, `lib.log_long_lines`, `lib.signals` |
| Library: data, same disguise as the program (A 2.2) | `lib.data`, `lib.conform`, `lib.conform_relayed` |
| Library: build (D 6.3) | `build.libbok`, `build.android_errors`, `build.android_commands`, `build.android_refused`, `build.targets` |
| Enrolment: formats, codes, vectors (D 13.2 to 13.5, 13.10) | `enroll.vectors`, `enroll.request`, `enroll.open_vector`, `enroll.open_reply_content`, `enroll.program_reply`. Control: `enroll.own_checks` |
| Enrolment: names (D 13.6) | `enroll.names`, `enroll.program_errors` |
| Enrolment: errors and their order, damaged and hostile replies (D 13.5, 13.9) | `enroll.open_codes`, `enroll.open_damaged`, `enroll.open_hostile` |
| Enrolment: foreign CA, exchanged, old and forwarded replies (A 7.2) | `enroll.trust`, `enroll.signature_as_certificate` |
| `bok enroll`: files, errors, template, `-cert`, `-qr` (D 13.7) | `enroll.program_reply`, `enroll.program_errors`, `enroll.program_template`, `enroll.existing_certificate`, `enroll.qr_code` |
| Code of the network (D 13.7) | `enroll.network_code` |
| `bok enroll`: code, passphrase, request only from a file or pipe, pasted messages (D 13.7) | `enroll.dialogue`, `enroll.pasted_attack` |
| Enrolment up to a working tunnel, renewal (A 7.2) | `enroll.complete`, `enroll.readme_command` |
| Invitations: format in both directions, checks and their order (D 14.2) | `invite.open_content`, `invite.open_codes`, `invite.open_hostile`, `invite.open_damaged`, `invite.file`, `invite.display`. Control: `invite.own_checks` |
| Invitations: exchanged files, foreign networks, replies as invitations (A 7.3) | `invite.trust` |
| `bok invite`: summary, errors, question, passphrase, `-file` (D 14.3) | `invite.summary`, `invite.errors`, `invite.dialogue`, `invite.file` |
| `bok invite`: addresses, renewal, `-list`, `-settings` (D 14.3) | `invite.addresses`, `invite.renewal`, `invite.certificate_list`, `invite.settings` |
| `bok invite`: QR codes, end of the display, size of the window (D 14.4) | `invite.display`, `invite.display_ends`, `invite.window_size`, `invite.parts_limit`. Control: `invite.own_checks` |
| Invitations: no secret in outputs and files (D 14.6) | `invite.secrets`, `invite.written_files`, `invite.file`, `invite.display`, `invite.display_ends` |
| Invitation up to a working tunnel, renewal, as documented (A 7.3) | `invite.complete`, `invite.readme` |
| Change of the CA, lost phone (A 7.2) | `enroll.change_ca`, `enroll.change_ca_nodes`, `enroll.lost_phone` |
| No secret in the output of the enrolment (D 13.7, 13.9) | `enroll.secrets` |
| Names: own rules against the table of cases, own formats, own node (D 15.3 to 15.7) | `names.own_checks`, `names.own_rules`, `names.own_peer`. Control: `names.own_faults` |
| Names: settings, errors with their lines, warnings of the zone, reload (D 15.2) | `names.settings_program`, `names.settings_files`, `names.settings_library`, `names.settings_reload` |
| Names: requests and replies of a lighthouse, no amplification, nonsense (A 7.5, D 15.7) | `names.exchange`, `names.change_during_transfer`, `names.through_a_relay`, `names.largest_list` |
| Names: what is collected and handed out (D 15.3, 15.8) | `names.back_to_the_former`, `names.longer_again`, `names.full_store`, `names.too_large`, `names.list_content`, `names.collecting`, `names.clock_and_ca`, `names.largest_list` |
| Names: file in the state directory (D 15.8) | `names.storage`, `names.storage_errors`, `names.file_calls`, `names.stored_at_the_end`, `names.collecting`, `names.package` |
| Names: who answers, `enabled`, firewall, no tun device (D 15.8) | `names.who_answers`, `names.switched_off` |
| Names: together with 1.0.0 and with plain Nebula (A 7.5) | `names.previous_version`, `names.old_lighthouse`, `names.previous_library`, `names.silent_lighthouse` |
| `bok ctl bok-names` (D 15.8), advice for ambiguous names | `names.command`, `names.ambiguous_names`, `names.advice`, `names.connected`, `names.hidden_rest`, `names.who_answers` |
| Names in `bok invite -settings`, warning about equal names (D 15.13) | `names.invite_settings`, `names.equal_names`, `names.unreadable_names` |
| Names in `bok_check`, `bok_names` with arguments (D 15.4, 15.5, 15.11) | `names.check`, `names.hosts_rules`, `names.hosts_calls` |
| Names on a phone: fetching, repetitions, rounds, waiting (D 15.7, 15.9) | `names.fetching`, `names.new_host`, `names.short_pause`, `names.by_itself`, `names.old_and_late`, `names.only_old`, `names.rebind_forgives`, `names.lost_at_the_start`, `names.outage`, `names.lossy_network`, `names.late_replacement`, `names.greedy_lighthouse`, `names.rebind_without_network`, `names.another_lighthouse`, `names.waiting_later`, `names.after_a_sleep`, `names.always_new`, `names.useless_lists`, `names.two_addresses`, `names.silent_lighthouse`, `names.waiting_queries`, `names.largest_fetch`, `names.without_lighthouse` |
| Names on a phone: random lengths of requests, seen from outside (A 2.2, D 15.7) | `names.request_sizes`, `names.fetching`. Control: `names.own_sizes` |
| Names on a phone: hostile lighthouses (A 7.5, D 15.7) | `names.hostile_lighthouses` |
| Names on a phone: own answers, packets, what stays inside (D 15.5, 15.10) | `names.lookups`, `names.over_ipv6`, `names.resolver`, `names.dns_section`. Control: `names.own_phone` |
| Names on a phone: answers of the app, TTL, sizes, 256 places (D 15.10, 15.12) | `names.app_answers`. Control: `names.own_phone` |
| Names on a phone: ports 53 and 853, fragments, forged answers (D 15.10) | `names.other_packets`, `names.without_socket` |
| `bok_names` and `bok_status` in all states, reload, `restart_required` (D 15.10, 15.11) | `names.calls`, `names.reloads`, `names.reloads_of_dns`, `names.without_socket` |
| `names_fd`, stops, floods (D 15.12) | `names.descriptors`, `names.stopping`, `names.flood` |
| Names with real program and library together | `names.together`, `names.first_list` |
| Groups for display (D 16.1, 16.2) | `groups.check`, `groups.hosts`, `groups.running`, `groups.command`, `groups.full_lists`, `groups.hostile` |
| Groups for display never reach the firewall (A 7.6, D 16.1) | `groups.firewall` |
| A phone without groups (D 16.3) | `groups.without_groups`, `groups.existing` |
| Order of all warnings, everything else as in 1.1.0 (D 16.3, 16.8) | `groups.order`, `groups.unchanged` |
| Size of the first packets (D 16.4, 16.9) | `size.table`, `size.capture_25519_v1`, `size.capture_25519_v2`, `size.capture_p256_v1`, `size.capture_p256_v2`. Control: `size.own_checks` |
| Warning about a large certificate (D 16.5) | `size.test_mode`, `size.sources`, `size.node_log`, `size.check`, `size.library_log`, `size.invite`, `size.enrolment` |
| `bok-cert sign` (D 16.6) | `size.sign`, `size.sign_unreadable` |
| Limits: fragments and receive buffer (D 16.4) | `size.limit_ipv4_direct`, `size.limit_ipv4_relayed`, `size.limit_ipv6_direct`, `size.limit_ipv6_relayed`, `size.limit_buffer_direct`, `size.limit_buffer_relayed` |
| Large certificates together with 1.0.0 and 1.1.0 (D 16.8) | `size.older_versions` |
| Who finds whom, a lighthouse behind NAT | `topology.lighthouse_not_found`, `topology.lighthouse_with_upstream`, `topology.lighthouse_symmetric`, `topology.lighthouse_forwarded`, `topology.different_lists`. Control: `topology.router` |
| A lighthouse in the list that cannot be reached | `topology.unreachable_lighthouse` |
| A LAN without the Internet, with and without a lighthouse of its own | `topology.offline`, `topology.second_process`, `topology.fixed_addresses` |
| Names from the lists of several lighthouses | `topology.names` |
| Packages (D 17.2, 17.3) | `updates.vectors`, `updates.takes_package`, `updates.accepts`, `updates.changed`, `updates.second_address`, `updates.refuses_1`, `updates.refuses_2`, `updates.refuses_3`, `updates.only_the_header`, `updates.largest`, `updates.other_formats`. Control: `updates.own_checks` |
| `bok update` (D 17.5) | `updates.tool_written`, `updates.tool_usage`, `updates.tool_errors`, `updates.tool_warnings`, `updates.tool_nothing`, `updates.tool_certificate`, `updates.tool_new_ca`, `updates.tool_clock`, `updates.tool_passphrase`, `updates.tool_files`, `updates.tool_foreign_links`, `updates.tool_keeps_record`, `updates.tool_record`. Control: `updates.own_tool` |
| Interruptions of `bok update` and several calls at the same time (D 17.5) | `updates.tool_interrupted`, `updates.tool_together`, `updates.tool_lock` |
| Settings for updates (D 17.6) | `updates.settings_program`, `updates.settings_library`, `updates.invite_settings` |
| Directory of a lighthouse (D 17.7) | `updates.directory`, `updates.newest_file`, `updates.limits`, `updates.changing_files`, `updates.reload_applies`, `updates.without_directory`, `updates.no_lighthouse` |
| Answers and report of a lighthouse (D 17.7, 17.8) | `updates.answers`, `updates.who_gets_what`, `updates.many_nodes`, `updates.report`. Control: `updates.own_lighthouse` |
| When and what a phone asks (D 17.8, 17.9) | `updates.until_the_first`, `updates.names_do_not_count`, `updates.updates_after_names`, `updates.older_lighthouse_1`, `updates.older_lighthouse_2`, `updates.older_lighthouse_3`, `updates.late_lighthouse_1`, `updates.late_lighthouse_2`, `updates.late_lighthouse_3`, `updates.after_an_hour`, `updates.not_before_an_hour`, `updates.rebind`, `updates.rebind_during_question`, `updates.searches_again`, `updates.broken_transfer`, `updates.allowed_later`, `updates.told_again`, `updates.tells`, `updates.lengths`, `updates.without_permission`, `updates.without_begin` |
| Several and hostile lighthouses, clocks (D 17.3, 17.9) | `updates.several`, `updates.bad_lighthouse_later`, `updates.three_beginnings`, `updates.removed_during_exchange`, `updates.names_its_problem`, `updates.hostile_answers`, `updates.lossy`, `updates.from_the_future`, `updates.wrong_clock`, `updates.clock_behind_at_first`. Control: `updates.own_phone` |
| What counts as reached (D 17.10) | `updates.reached`, `updates.not_reached`, `updates.refused_certificate`, `updates.goes_back` |
| Functions of the library for updates (D 17.11) | `updates.version`, `updates.field_of_check`, `updates.calls`, `updates.replaced_event`, `updates.update_stops` |
| Change of the network key and of the CA, lost phone (D 17.12) | `updates.network_key`, `updates.new_ca`, `updates.too_early`, `updates.lost_phone` |
| Updates with everything together, older versions, nothing else changes (D 17.13) | `updates.together_automatic`, `updates.older_versions`, `updates.as_before` |
| `bok_rebind`: the old way is dead, and the pause does not come back (1.4.0) | `rebind.leave_direct`, `rebind.leave_relayed`, `rebind.leave_found`, `rebind.return_direct`, `rebind.return_found`, `rebind.back_and_forth` |
| `bok_rebind`: peers, lighthouses and relays with older versions (1.4.0) | `rebind.leave_older` |
| `bok_rebind`: the old way still works (1.4.0) | `rebind.unchanged`, `rebind.still_works` |
| `bok_rebind`: many calls, peers that are not in use (1.4.0) | `rebind.ten_calls_unchanged`, `rebind.ten_calls_moved`, `rebind.ten_calls_recover` |
| `bok_rebind` without a network, and twice for one change (1.4.0) | `rebind.no_network`, `rebind.no_second_call`, `rebind.network_back_4`, `rebind.network_back_8`, `rebind.network_back_30`, `rebind.pair_without_network`, `rebind.pair_too_early` |
| `bok_rebind` during start, stop and reload (1.4.0) | `rebind.start_and_stop`, `rebind.reload` |
| The program notices a change of the network (1.4.0) | `watch.leave`, `watch.leave_after_a_gap`, `watch.come_home`, `watch.come_home_after_a_gap`, `watch.cable_to_wifi`, `watch.wifi_to_cable` |
| `bok.watch_network` (1.4.0) | `watch.option`, `watch.option_library`, `watch.switched_off` |
| Changes that lead to no peer cause nothing (1.4.0) | `watch.servers_daily_work`, `watch.servers_storm` |
| The system does not let the program watch (1.4.0) | `watch.cannot_watch` |
| No C compiler for program and package (D 6.2) | `build.no_compiler` |
| Throughput and latency (A 2.2) | `perf.direct`, `perf.offloads`, `perf.relayed` |
| Throughput with names compared with 1.0.0 (D 15.14) | `perf.names_lighthouse`, `perf.names_library` |

`self.readme` checks that this table names every test.

## Not tested here

- Pastes with a pause of more than a tenth of a second. If the first part ends `bok enroll`, for
  example with Ctrl-C, the shell gets the next one.
- A camera that reads the QR codes of `bok enroll -qr` and `bok invite` from a screen. The tests
  read their content from the printed characters.
- The end of the display of `bok invite` after 5 minutes. A unit test covers it.
- The receiver of the parts of an invitation, which belongs to the app.
- Real networks and real filters. An even distribution of bits and sizes does not prove that
  no filter recognises the traffic.
- Timing. Nebula's fixed timers remain visible, as section 12 of the architecture says.
- An attacker on the path who holds back a packet and delivers it first.
- Real NAT routers. Those of `topology` are part of the suite: one keeps the port and lets in every port of
  an address that was contacted, the other one is symmetric. NAT64 gateways are missing. The address arithmetic
  for 64:ff9b::/96 is tested by injection.
- A computer that really sleeps. The tests simulate it, but `CLOCK_MONOTONIC` does not stop.
- Names of hosts: panics in fetching and lookups, 32-bit lengths with `GOARCH=386`, segmented packets
  of the tun device, the limit of 1 hour for a list, pauses of more than 60 seconds after a large list,
  what a lighthouse remembers about certificates for which it has no room, a service that has failed, storage under systemd itself, and that no
  system call at all is made while nothing is looked up. The tests only see that nothing is sent. Also a second
  reply with the same hash and another length, which the documents leave open.
- Large certificates on real lines with less than 1500 bytes, and whether real networks drop fragments. The
  nodes of the tests put none together, which has the same effect.
- Updates: the table of section 17.10 in the app, `bok update` waiting for a lock for 5 minutes, more than 4096
  nodes that ask one lighthouse, a panic in a step, numbers with 32 bits, a night of sleep on a real phone, and the
  service under systemd. The time after which a lighthouse with a damaged package is asked again is only tested
  for the first hour.
- Changes of the network: real Wi-Fi and mobile networks, IPv6 outside, more than two tunnels in use at a change, a
  LAN elsewhere with the same addresses as at home, and a reload that changes `bok.watch_network`.
- Android, the real NDK, 32-bit libraries, and the use through JNI.
- That the library itself makes the tun descriptor non-blocking. Nebula does it too on Linux.
- A log line after the end of a node. The tests look for one, but cannot provoke it.
- A panic inside the library, in a call or in one of Nebula's goroutines.
- More than eight nodes, and the limit of 4096 addresses in the table of handshakes.
- A key without its prefix that is given as a flag, `bok -KEY`. The flag parser cuts off the
  `=`, so the error message shows the rest of the key.
- The accepted gaps in hiding misplaced keys (D 4.4), apart from the 7 characters that the
  YAML decoder may quote.
- A program without the socket hook, since it cannot be built from outside. Unit tests cover it.
- Windows, macOS, FreeBSD, arm64, the Debian package and the systemd service itself.
