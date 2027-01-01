# Reconnecting after a change of the network: review of correctness, concurrency and design

State: commit `da9cdd1` on branch `rebind`, compared with its parent `fa0a046` (code of 1.3.0). Commit `3703994` was not reviewed.
The review was stopped before its end, because the function will not be released. Own clones are deleted.

Marks: **Confirmed** = run with real nodes in `test/net/lib/home.py`, or an exact chain of code that the log shows. **Read** = only
from the code. **Suspected** = plausible, not shown. None of the corrections below has been run in the network tests: one variant was
built and passed the unit tests of `internal/node`, except for one that expects the old repetition. Its network run was interrupted.

**Result: one critical defect, one major regression, 4 minors.** The critical one cuts connections that 1.3.0 keeps.

## Defects

### C1. Critical, confirmed: working tunnels to relays are replaced, and connections through them stop for 21 s, repeatedly
`internal/node/renew.go` 121 (check only in `rebind`), 194 to 212 (`look`), 265; `internal/transport/arrivals.go`, `note`.

A relayed packet increases the message counter of the tunnel to the relay, so the renewer counts it as sent there. The answers also
come as relayed packets, and `note` counts them only for the inner tunnel. So a tunnel to a relay that carries a connection looks
silent. `rebind` leaves out tunnels that carry others at that moment, but nothing checks this later.

Scenario: a phone has only its tunnels to the lighthouses and changes the network. 2 s later the user opens a connection that
needs a relay. Tried with two lighthouses that are relays, two computers, one ping every 0.2 s for 45 s, one run each:

| | Lost pings | Pauses |
|---|---|---|
| parent (1.3.0) | 0 of 220 | none |
| `da9cdd1` | 203 of 220 and 203 of 219 | 21.2 s twice, for both computers |

Log: both relay tunnels are taken for silent 0.5 s after the first data, a new handshake succeeds, `CloseTunnelThrough` closes the
old one, and with it Nebula deletes the relays on it (`unlockedDeleteHostInfo`). Then `unable to find host with relay`, and the
connection waits until Nebula's timers find it dead. The same follows after the next start, as long as the 30 s and the 4 attempts
last. The tunnels to the computers are not watched, because they did not exist at the call.
The tests of the commit miss it: they connect to the computers before the change, so the relay tunnels are always left out.

Proposals, not run in the network:
- small: in `look`, stop watching a tunnel that has answered and for which `CurrentRelaysThroughMe` is not empty.
- better: read what has arrived from Nebula instead, see "Simpler".

### M1. Major, confirmed: after a longer time without a network, up to 5.7 s instead of about 1 s (`renew.go` 246). Point 4
This is a regression. DESIGN 18.5 and 18.8 describe it as a case that is "not covered" and "as in 1.3.0", which is wrong.

First reply after the network came back, both versions at the same six durations (26 to 36 s, second call): parent 0.5 to 1.2 s,
`da9cdd1` 0.6 to 3.0 s. `da9cdd1` alone, 20 to 44 s in steps of 1 s, with and without a second call: 10 of 50 above 3 s, at most
5.7 s. The same 50 runs with the parent were interrupted, so its rare cases are not known.

Reason, from the logs:
1. In 1.3.0 all tunnels end together. The next packet begins the handshake with the peer, whose question to the lighthouse begins that
   with the lighthouse. Both run and end in step, so the question is always waiting in a handshake that is still alive.
2. In the new version the handshakes for the peers repeat from 0.5 s on, so they are out of step with those for the lighthouses.
3. The question for the peer then waits in an older handshake with the lighthouse. That one times out and the question is lost.
   Nebula asks again only at its fifth attempt, which is also too early.
4. The network returns, the lighthouse answers at once, but the handshake with the peer knows no address and sends nothing until it
   times out. Only the next one works.

Simple change, not run in the network: repeat only within the first 10 s after the change (`&& now-r.changed < busyTime`). The
second handshake then ends at about 14 s, before Nebula deletes the tunnels at 15 to 20 s, and everything is as in 1.3.0 again.

### m1. Minor, confirmed: traffic without answers causes 4 handshakes in a tunnel that works (`renew.go` 311)
A stream in one direction (one UDP packet every 0.2 s, no answer), call without a change: 4 handshakes within 5 s, the tunnel is
replaced each time. Parent: none. No packet was lost. By the code the same holds for packets that the peer's firewall drops (read).
ARCHITECTURE 7.8 says that "a tunnel that still works is not touched".
Proposal: judge by the answer to a test packet, not by the traffic of the user.

### m2. Minor, read: the message about the end can go through the wrong relay (patch, `CloseTunnelThrough`, line 83)
`InsertRelayTo` appends. If the old tunnel used relay A and the new one relay B, the list is A, B. `sendNoMetrics` takes the first
relay that is still `Established`, which is A, the dead one. The message is lost and the peer may return to the old tunnel. My run
for this was covered by C1 and proves nothing.
Proposal: send with a `HostInfo` of its own, which has the keys and index of the old tunnel and the way of the new one. Then
`old.remote.Store(nil)` and the change of a shared object are not needed either.

### m3. Minor, read: two small windows in which the old tunnel is not closed
- `look`: the new tunnel appears between `closeSilent` and `GetHostInfoByVpnAddr`. `follow` clears `isSilent`, so nobody closes it.
- `rebind`: a second call between the end of the handshake and the next look (100 ms) puts the new tunnel into `before`.
Result as with a lost message: possibly a second pause of about one second.

### m4. Minor: documents
- M1 and m1 above.
- DESIGN 18.5, "one or two unnecessary handshakes" for answers later than 0.5 s: `silences` allows 4. Seen: up to 2 for each peer.
- DESIGN 18.4, "packets on their way are not at risk, because nothing has arrived through this tunnel": not true for m1.
- DESIGN 18.2, "a relay usually has an address that works everywhere, so its tunnel follows by itself": says nothing about C1.

## Point 1: races and lifetimes. Read, no defect found
- The goroutine ends with the context of the node, or when nothing is left. After a stop at most a few more looks are possible,
  because `select` picks at random. They find no tunnels, or call functions that do nothing on a stopped node.
- `isRunning` changes only under `mu`, so there is never a second goroutine and no call is lost. A second start has its own renewer.
- Lock order: `renewer.mu`, `stateLock`, host map, lighthouse. No way in the opposite direction found. `QueryServer` does not block.
- Both patch functions send while they hold `stateLock`, as `RebindUDPServer` does already. `Stop` waits for these few packets at
  most. The other way round, a caller can wait for `f.Close` under `stateLock`, in the worst case 5 s (`readerShutdownTimeout`).
  1.3.0 has the same wait in `RebindUDPServer`.

## Point 2: Nebula. Read, except C1
- State bits: only the tunnel in use for each peer is tested, not a second one through which only the peer sends. Harmless.
- Several VPN addresses: handled, both by the list and by the check of the first address.
- Counters near exhaustion: the message is dropped, the tunnel is closed locally. Correct.
- `closeTunnel` with packets in flight: as in Nebula's own `CloseTunnel`. Late packets are dropped.

## Point 3: `arrivals.go`. Read
No access outside a packet: masked ones have at least 32 bytes, sealed ones at least 16, and the inner length is checked. Without a
call it costs one atomic read. Its fault is C1: it does not see what a tunnel to a relay receives.

## Point 5: slow and lossy lines. Confirmed within these limits
Delay and loss were added in the router of the test network, one run each.

| Case | `da9cdd1` | Parent |
|---|---|---|
| Call without a change, answers after 0.3 to 2 s, a ping every 0.2 s | nothing lost, no handshake for silence | nothing lost |
| The same, a ping every 1 or 3 s, answers after 0.4 to 1 s | nothing lost, 0 to 2 handshakes for each peer | not run |
| Change of the network, answers after 0.8 and 1.4 s | pause 2.5 and 3.7 s, 2 handshakes for each peer | 23 and 24 s |
| The same with 10% loss in each direction | pause 2.5 s | 22 s |
| Call without a change, 10 to 20% loss in each direction | 1 to 3 handshakes for each peer, loss as without a call | not run with a call |

It does not oscillate: at most 4 handshakes for silence and 1 for the direct way after each call. A working tunnel can be closed if
the only answer is lost, but then the new one works. No additional loss was seen. Answers after 2 s with little traffic could not be
measured, the test did not get that far.

## Point 6: simpler
- **`arrivals.go`, its tests and the changes in the receive path can go** (about 170 lines with tests). Nebula keeps the highest
  authenticated counter for each tunnel in its replay window (`ConnectionState.window.current`), also for relayed packets of a tunnel
  to a relay. A function of about 10 lines in the patch can read it. This removes the cause of C1, cannot be forged, and costs
  nothing for each packet. Built, not run.
- **The handshake for the direct way** (`wantsDirect`, `triedDirect`, `directFrom`, `punchTime`, `sameChange`). Without it a phone that
  comes home stays at the relay for about 1000 packets, as in 1.3.0.
- **The table `silences`**: one time and at most 2 attempts. Lost: some help after a second lost message.
- **Judging by test packets only** makes `answered`, `unanswered` and the rule for the last packet unnecessary, and removes m1.

## Known faults in Nebula
Read on github.com/slackhq/nebula on 2027-01-01. Comparisons are from the code, not run, unless marked.

**PR 1981** (open, for 1.13.0): an authenticated test packet goes to all other known addresses, and the same tunnel moves.
- Safer as a core where a direct way exists: no second tunnel, nothing to close, no return to an old tunnel, no replaced relay
  tunnel. It does not help if only a relay works outside, its author names relays as a later change. A handshake is still needed there.
- As it is, it would not solve our case. It starts only if sending fails at once. A private address is usually accepted by the
  mobile network and the packets vanish, which the author names as "still takes the old path". A call after the change would be needed.
- Its side effects with us: a tunnel in use that gets a test and does not answer is deleted after about 15 s, which 1.3.0 does as
  well if something is sent. Idle tunnels get no test and stay. Lighthouses: our test goes only to the address in use, so it
  does not move clients. But nothing in the code forbids the call on a lighthouse. Only phones call it in this commit.
- **Upgrade to 1.13.0, independent of this function:** the change gives `udp.Conn.WriteBatch` a third argument, so `internal/transport`
  must be adapted. It also reads the header of a refused packet after `WriteBatch` has failed. Bok masks packets in place before that,
  so Nebula would read a masked header and find no tunnel. Its data path would silently do nothing under Bok, unless the wrapper
  restores the header first. Our two functions in `bok.go` do not overlap with it in the text.

**PR 2049** (open): an idle relayed tunnel loses its relay when the tunnel to the relay is replaced.
- Yes, this commit causes it more often. C1 is this fault, confirmed, and not only for idle connections. 1.3.0 replaces the
  tunnel to a relay only if it is dead. With C1 corrected, I see no additional cases.

**Issue 1748** (open): a stale direct address, while answers through a relay keep the tunnel alive.
- I found no way into this state through the commit. `old.remote.Store(nil)` concerns a tunnel that is removed directly afterwards,
  and a new handshake sets a direct address only after an exchange in both directions.
- The commit does not heal it either: the answers through the relay count as a sign of life, so there is no handshake.

**PR 900, issue 893**: direct tunnels that are made again and again on bad lines.
- The attempt for the direct way cannot loop: `triedDirect` allows one for each call, and not again within 3 s.
- But each later call tries again. A phone that is better off with the relay can move to a bad direct way sooner than with 1.3.0,
  which tries only every 1000 packets. Suspected, not run.

## Not checked
- Corrections in the network tests, and a comparison with a variant that only sends test packets (built, not run).
- Race detector, Nebula's own tests, the complete test suite. The author's results were not repeated.
- The parent for the 50 runs of M1, and for a relay that disappears (m2).
- Peers with older versions, IPv6, several VPN addresses with real nodes, a reload during a change, battery use, a real phone.
- Commit `3703994`.

## For the experimental branch
C1 and M1 should be written into DESIGN 18.9 of the branch. The test that shows C1: network `relayed`, start the phone without
connecting to the computers, wait 4 s, move, `bok_rebind`, wait 2 s, then ping both for 45 s.
