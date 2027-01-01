# Experiment: faster reconnect after a change of the network

**This branch is experimental. It is not released, not finished and not for use.** It has a critical
defect, see below. Bok stays at version 1.3.0, which does not contain any of this.

## Why it was stopped

A device that changes its network with an open connection loses it for about 20 seconds, for example a
phone that leaves home while it is connected to a computer there by its private address. Nothing is
lost for good, Bok recovers by itself. The remedy has to replace tunnels that are in use, which is the
core of Nebula. The gain does not justify that risk. Nebula works on the same problem itself.

## What is here

| Commit | Content |
|---|---|
| Reconnect at once after a change of the network | For phones, after `bok_rebind`. [DESIGN.md](DESIGN.md) section 18, 41 more lines in the patch for Nebula |
| Notice changes of the network on Linux | For the program `bok`, option `bok.watch_network`. DESIGN.md section 19 |
| Network tests | Groups `rebind` and `watch`, see [test/README.md](../test/README.md) |

Packages made from this branch have the version `1.3.0+experimental1`. Versions up to 1.3.0 refuse a
configuration that contains `bok.watch_network`.

The other documents in this branch describe the function as if it were part of Bok. The reviews show
where they are wrong.

## Measured

In network namespaces on Linux, without loss of packets. Never with a real phone or notebook.

| Change | 1.3.0 | This branch |
|---|---|---|
| Phone leaves or comes home | 16 to 22 s | 0.6 to 1.9 s |
| Notebook with Linux leaves or comes home | 16 to 24 s | 1.5 to 2.3 s |
| Lighthouse | no pause | no pause |

Without new code, `timers.connection_alive_interval: 2` and `timers.pending_deletion_interval: 3` on the
notebook alone gave 6 to 8 s, one run for each of four changes. **This is not a recommendation:** on lines
with losses, short timers can end tunnels that work, and that was not tested.

The unit tests pass, and 35 of 36 tests in the groups `rebind`, `watch` and `docs`. `rebind.network_back_30`
fails now and then because of defect 2. The tests do not find defect 1. The complete suite was not run on
this state.

## Known defects

Details of the first three and the way to show them: [review](experiment/review-correctness.md). The last
two are from a separate review of the security. None of them is corrected here.

1. **Critical: working tunnels to relays are replaced.** If a connection through a relay begins shortly
   after the change, it stops for about 21 seconds, more than once. 203 of 220 pings were lost, with
   1.3.0 none.
2. **Major: slower than 1.3.0 after a long time without a network.** In 10 of 50 runs more than 3 s, at
   most 5.7 s. 1.3.0 needed about 1 s.
3. Minor: needless handshakes in working tunnels, two short windows in which the old tunnel stays, and a
   last message that can go through a dead relay.
4. Minor: a hostile node of the same network can make a list in the memory of a phone grow slowly.
5. Minor: who replays a recorded handshake just after a change can interrupt a slow tunnel once.

The reviews cover the first commit only. **The detection on Linux was never reviewed.**

## Lessons

- **A new handshake is not enough.** The old tunnel keeps its mark of incoming traffic. The node with the
  lower address makes it primary again at its next check, and the pause comes back. This can be the
  other node, also one with an older version.
- Packets through a relay count as sent in the tunnel to the relay, but not as received there.
- While a handshake is pending, Nebula ignores the wish for another one. A call that comes before the
  network can be used blocks the next one for up to 7 seconds.
- A packet to a private address of another network vanishes without an error. So a solution that waits
  for an error in sending does not see this case.

## State in Nebula, January 2027

- [Pull request 1981](https://github.com/slackhq/nebula/pull/1981), open, planned for 1.13.0: moves the same
  tunnel to another address of the peer, without a handshake. It starts when sending fails, so it does
  not cover the phone that leaves home.
- [Pull request 1816](https://github.com/slackhq/nebula/pull/1816), in 1.12.0: macOS notices changes of the
  network.
- [Pull request 2049](https://github.com/slackhq/nebula/pull/2049), open: idle tunnels lose their relay when
  the tunnel to the relay is replaced. Defect 1 is the same fault.
- [Issue 1748](https://github.com/slackhq/nebula/issues/1748), open: a dead address stays in use while answers
  come through a relay.
- The default timers of 5 and 10 seconds exist since version 1.0.0. No reasons for them were found.

**For the move to Nebula 1.13.0:** pull request 1981 reads the header of packets that could not be sent,
after Bok has masked it. Without a change in Bok's socket wrapper, that function would do nothing for data
packets, and nobody would notice.

## If the work is taken up again

1. Look first at what the current version of Nebula does.
2. Use Nebula's own counter of received packets instead of `internal/transport/arrivals.go`. This removes
   the cause of defect 1 and about 170 lines in the path of every packet.
3. Repeat handshakes only in the first 10 seconds after the change, against defect 2. Not tried.
4. Add a test for defect 1: a connection that begins after the change. The existing tests connect before.
5. Test lines with losses, and real devices.
