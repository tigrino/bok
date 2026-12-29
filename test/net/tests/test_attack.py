"""What an attacker without the network key can achieve with captured and invented packets.

Each scenario is a function that also works with plain Nebula. The group "self" runs them
that way and expects replies, which shows that the checks here can fail.
"""
import os
import random
import re
import time

import wire
from harness import test
from lab import PORT, Lab, gap


def record(lab, a, b, seconds=6):
    """Lets a talk to b from the very first packet. Returns the ping replies and all
    datagrams sent to b, handshakes included."""
    t = lab.t
    since = time.time()
    replies = a.ping(b, seconds, 0.05)
    t.need(len(replies) > 40, "the nodes reach each other")
    packets = [p.data for p in lab.capture.select(dst=b.addr, since=since)]
    t.need(len(packets) > 40, f"packets for the replay were captured: {len(packets)}")
    return packets


def handshakes(lab, packets):
    """Copies of handshake 1 among recorded datagrams. Each one is good for one reply at most."""
    if lab.A.plain:
        return sum(p[:1] == b"\x10" and p[8:16] == b"\0" * 7 + b"\1" for p in packets)
    return sum(1 for p in packets if (d := wire.decode(p, [lab.key])) and d.is_handshake1)


def damaged(packets):
    """Variants of recorded datagrams that a prober without the key can make."""
    rng, flips, spliced, cut = random.Random(5), [], [], []
    for p in packets * 2:
        if len(p) < 32:
            continue
        b = bytearray(p)
        b[rng.randrange(16)] ^= 1 << rng.randrange(8)
        flips.append(bytes(b))
        spliced += [p[:16] + os.urandom(len(p) - 16), p[:16] + rng.choice(packets)[16:]]
        cut += [p[:rng.randrange(len(p))], p + b"\0", p[16:]]
    return {"changed header bit": flips, "spliced body": spliced, "other length": cut}


def invented():
    """Datagrams that somebody who knows Nebula or Bok sends without a key."""
    guess = wire.Key()
    return {"random": [os.urandom(random.randrange(0, 1400)) for _ in range(2000)],
            "Nebula tunnel data": [wire.header(1, random.getrandbits(32), n) + os.urandom(80) for n in range(1, 60)],
            "Nebula handshake": [wire.header(0, 0, 1) + os.urandom(250) for _ in range(20)],
            "Nebula lighthouse and test": [wire.header(k, 5, 1) + os.urandom(40) for k in (3, 4, 5, 6)] * 5,
            "Bok with a guessed key": [guess.mask(wire.header(1, 7, 1) + bytes(50)),
                                       guess.seal(wire.header(0, 0, 1) + bytes(200), 1, time.time())] * 10}


@test(secs=14)
def replay_same_node(t):
    """All recorded packets sent again to the same node, also with the sender's address"""
    lab = Lab(t).start()
    packets = record(lab, lab.A, lab.B)
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies to copies from another address")
    since, log = time.time(), len(lab.B.log())
    lab.send(lab.B, packets, src=lab.A.addr, sport=PORT)
    time.sleep(1)
    answers = [d for _, d in lab.decode(lab.capture.select(src=lab.B.addr, dst=lab.A.addr, since=since))
               if d.form == "packet" and d.type in (wire.HANDSHAKE, wire.RECV_ERROR)]
    t.equal(len(answers), 0, "handshakes and errors to the original sender because of copies")
    t.equal(lab.B.grep("Handshake message received", log), [], "handshakes that the node took from copies")
    t.check(lab.B.counters()["bok.drop.replayed"] > 0, "sealed copies were recognised")
    t.check(len(lab.A.ping(lab.B, 2)) > 5, "the tunnel still works")


@test(secs=16)
def modified(t):
    """Changed, spliced, cut and invented packets get no answer and disturb nothing"""
    lab = Lab(t).start()
    packets = record(lab, lab.A, lab.B)
    ping = lab.A.ping_background(lab.B, 9, 0.05)
    start = time.time()
    for name, forged in {**damaged(packets), **invented()}.items():
        t.equal(len(lab.attack(lab.B, forged, wait=0.5, pace=0.0002)), 0, f"replies to {name}")
        lab.send(lab.A, forged[:300], src=lab.B.addr, sport=PORT, pace=0)
    replies = ping.join()
    t.note(longest_gap=round(gap(replies, start, replies[-1]), 2))
    t.check(gap(replies, start) < 1.5, "the tunnel was not interrupted")


@test(secs=14)
def replay_other_node(t):
    """Copies sent to another node: silence with public_addrs"""
    lab = Lab(t, "LABC").public("C").start()
    packets = record(lab, lab.A, lab.B)
    before = lab.C.counters()
    t.equal(len(lab.attack(lab.C, packets)), 0, "replies of a node with public_addrs")
    after = lab.C.counters()
    sealed = sum(1 for p in packets if (d := wire.decode(p, [lab.key])) and d.form == "packet")
    t.need(sealed and handshakes(lab, packets), "the recording contains a handshake")
    t.equal(after["bok.drop.destination"] - before["bok.drop.destination"], sealed,
            "packets dropped because of the destination")


@test(secs=14)
def replay_other_node_unprotected(t):
    """The accepted gap: without public_addrs one reply per handshake copy, and only once"""
    lab = Lab(t, "LABC").start()
    packets = record(lab, lab.A, lab.B)
    copies = handshakes(lab, packets)
    t.need(copies, "the recording contains a handshake")
    first, second = len(lab.attack(lab.C, packets)), len(lab.attack(lab.C, packets))
    t.note(handshake_copies=copies, replies=first, replies_to_second_attempt=second)
    t.check(first <= copies, f"{first} replies to {copies} copies of handshakes")
    t.equal(second, 0, "replies to the second attempt")


@test(secs=18)
def replay_dead_peer(t):
    """The handshakes to a peer that is down, sent to another node with and without public_addrs"""
    lab = Lab(t, "LABC").public("L").start()
    record(lab, lab.A, lab.B, 3)
    lab.B.kill()
    since = time.time()
    lab.A.ctl("close-tunnel", lab.B.vpn, "-local-only")
    lab.A.ping(lab.B, 7, 1)
    packets = [p.data for p in lab.capture.select(src=lab.A.addr, dst=lab.B.addr, since=since)]
    copies = handshakes(lab, packets)
    t.need(copies >= 8, f"copies of the handshake were captured: {copies}")
    t.equal(len(lab.attack(lab.L, packets)), 0, "replies of the node with public_addrs")
    first, second = len(lab.attack(lab.C, packets)), len(lab.attack(lab.C, packets))
    t.note(handshake_copies=copies, replies=first, replies_to_second_attempt=second)
    t.check(first <= copies, f"{first} replies to {copies} copies of handshakes")
    t.equal(second, 0, "replies to the second attempt")


def restart(lab, node, offset=None):
    node.kill()
    if offset is not None:
        node.offset = offset
    node.start()


@test(secs=16)
def replay_after_restart(t):
    """Copies directly after a restart: old handshakes and data of dead tunnels get no answer"""
    lab = Lab(t, net="pub").public("L", "A", "B").start()
    packets = record(lab, lab.A, lab.B)
    t.need(handshakes(lab, packets), "the recording contains a handshake")
    restart(lab, lab.B)
    before = lab.B.counters()
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies")
    after = lab.B.counters()
    t.check(after["bok.drop.time"] > before["bok.drop.time"], "sealed copies were too old")
    t.check(after["bok.recv_error.held"] > before["bok.recv_error.held"],
            "Nebula wanted to answer the data packets, and Bok did not let it")


@test(secs=44, cost=0)
def replay_after_restart_sender_ahead(t):
    """The accepted gap: the sender's clock is 30 s ahead, one reply per handshake copy, only once"""
    lab = Lab(t)
    lab.A.offset = 30
    lab.start()
    # To A, its peers are 30 s behind. It rejects what seems older than its own start.
    time.sleep(31)
    packets = record(lab, lab.A, lab.B)
    copies = handshakes(lab, packets)
    restart(lab, lab.B)
    first, second = len(lab.attack(lab.B, packets)), len(lab.attack(lab.B, packets))
    t.note(handshake_copies=copies, replies=first, replies_to_second_attempt=second)
    t.check(first <= copies, f"{first} replies to {copies} copies of handshakes")
    t.equal(second, 0, "replies to the second attempt")


def started_with_wrong_clock(t, offset):
    lab = Lab(t)
    lab.B.offset = 0
    lab.start()
    packets = record(lab, lab.A, lab.B)
    restart(lab, lab.B, offset)
    time.sleep(1.2)
    lab.B.set_clock(0)
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies to copies after the clock was corrected")
    start = time.time()
    t.check(lab.connected(lab.A, lab.B, 30), "the peers connect again")
    t.note(connected_after=round(time.time() - start, 1))


@test(secs=26)
def start_clock_behind(t):
    """Started with a clock 60 s behind that is corrected later: no reply, peers connect"""
    started_with_wrong_clock(t, -60)


@test(secs=26)
def start_clock_ahead(t):
    """Started with a clock 60 s ahead that is corrected later: no reply, peers connect"""
    started_with_wrong_clock(t, 60)


@test(secs=16)
def clock_step_back(t):
    """A clock that is set back by 5 s or 60 s does not make packets valid that were accepted before"""
    lab = Lab(t)
    lab.B.offset = 0
    lab.start()
    # Packets stamped in the second of the start are rejected, so the cache does not know
    # them. clock_step_back_after_restart covers those.
    time.sleep(1.2)
    packets = record(lab, lab.A, lab.B)
    for step in (-5, -60, 0):
        lab.B.set_clock(step)
        t.equal(len(lab.attack(lab.B, packets)), 0, f"replies with the clock at {step} s")
    t.check(len(lab.A.ping(lab.B, 2)) > 5, "the tunnel survived the steps")


@test(secs=16)
def clock_step_back_after_restart(t):
    """The accepted gap: a restart empties the cache, then the clock is set back by 20 s. The
    calculated start moves back as well. One reply per handshake copy, only once"""
    lab = Lab(t)
    lab.B.offset = 0
    lab.start()
    packets = record(lab, lab.A, lab.B)
    copies = handshakes(lab, packets)
    t.need(copies, "the recording contains a handshake")
    restart(lab, lab.B)
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies after the restart")
    log = len(lab.B.log())
    lab.B.set_clock(-20)
    first, second = len(lab.attack(lab.B, packets)), len(lab.attack(lab.B, packets))
    t.note(handshake_copies=copies, replies=first, replies_to_second_attempt=second,
           tunnels_moved_to_attacker=len(lab.B.grep("Host roamed.*newAddr=" + re.escape(lab.attacker), log)))
    t.check(first <= copies, f"{first} replies to {copies} copies of handshakes")
    t.equal(second, 0, "replies to the second attempt")


@test(secs=268, timeout=330, cost=0)
def clock_step_back_after_expiry(t):
    """The accepted gap: nonces have expired, then the clock is set back. One reply per copy"""
    lab = Lab(t)
    lab.B.offset = 0
    lab.start()
    packets = record(lab, lab.A, lab.B)
    recorded = time.monotonic()
    copies = handshakes(lab, packets)
    # Two minutes later the time check rejects them, after four the nonces are gone.
    time.sleep(125)
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies after 125 s")
    time.sleep(max(0, recorded + 252 - time.monotonic()))
    t.equal(len(lab.attack(lab.B, packets)), 0, "replies after 252 s")
    lab.B.set_clock(-(time.monotonic() - recorded) - 5)
    first, second = len(lab.attack(lab.B, packets)), len(lab.attack(lab.B, packets))
    t.note(handshake_copies=copies, replies=first, replies_to_second_attempt=second)
    t.check(first <= copies, f"{first} replies to {copies} copies of handshakes")
    t.equal(second, 0, "replies to the second attempt")


def harvest(lab, other):
    """Replays packets from A to B at another node, and forwards its answers to A with the
    address of B. Returns what the attack did to the tunnel between A and B.

    A must not have public_addrs. It would then reject the answers itself, since they were
    made for the attacker's address, and the other node's mistakes would not show."""
    a, b = lab.A, lab.B
    ping = a.ping_background(b, 17, 0.05)
    time.sleep(6.5)
    packets = [p.data for p in lab.capture.select(src=a.addr, dst=b.addr)]
    lab.t.need(len(packets) > 60, "packets from A to B were captured")
    log, start = len(a.log()), time.time()
    replies = [p.data for p in lab.attack(other, packets)]
    lab.send(a, replies, src=b.addr, sport=PORT)
    pings = ping.join()
    return {"replies": len(replies), "new handshakes": len(a.grep("Handshake message sent", log)),
            "gap": round(gap([x for x in pings if x > start - 1]), 2)}


def undisturbed(t, result):
    t.note(**result)
    t.equal(result["new handshakes"], 0, "handshakes that A had to repeat")
    t.check(result["gap"] < 1, f"the tunnel was interrupted for {result['gap']} s")


@test(secs=22)
def foreign_recv_error(t):
    """Errors of one node are useless against the tunnel to another, with routable addresses"""
    lab = Lab(t, "LABC", net="pub").public("L", "B", "C").start()
    result = harvest(lab, lab.C)
    undisturbed(t, result)
    t.equal(result["replies"], 0, "replies of the other node")


@test(secs=22)
def foreign_recv_error_shared_address(t):
    """The same if the other node lists a private address that B uses as well"""
    lab = Lab(t, "LABC").public("L", "B", "C")
    lab.C.config["bok"]["public_addrs"].append(lab.B.addr)
    lab.start()
    result = harvest(lab, lab.C)
    undisturbed(t, result)
    # The handshakes to B are valid for C too, which section 12 of the architecture accepts.
    errors = [d for _, d in lab.decode(lab.capture.select(src=lab.C.addr)) if d.type == wire.RECV_ERROR]
    t.equal(len(errors), 0, "recv_error packets from the other node")
    t.check(lab.C.counters()["bok.recv_error.held"] > 0, "precondition: Nebula wanted to send errors")


@test(secs=22)
def foreign_recv_error_unprotected(t):
    """The same against a node without public_addrs"""
    lab = Lab(t, "LABC").start()
    undisturbed(t, harvest(lab, lab.C))


@test(secs=16)
def relay(t):
    """Copies and changed packets sent to a relay get no answer"""
    lab = Lab(t, "LARB", isolated="AB").public("L", "R").start()
    since = time.time()
    t.need(len(lab.A.ping(lab.B, 6, 0.05)) > 40, "the nodes reach each other")
    packets = [p.data for p in lab.capture.select(dst=lab.R.addr, since=since)]
    t.need(len(packets) > 100, "packets to the relay were captured")
    t.equal(len(lab.attack(lab.R, packets)), 0, "replies of the relay to copies")
    for name, forged in damaged(packets).items():
        t.equal(len(lab.attack(lab.R, forged, wait=0.4, pace=0.0002)), 0, f"replies of the relay to {name}")
    to_b = [p.data for p in lab.capture.select(dst=lab.B.addr)]
    t.equal(len(lab.attack(lab.R, to_b)), 0, "replies of the relay to packets for B")
    t.equal(len(lab.attack(lab.L, packets + to_b)), 0, "replies of the lighthouse to all of them")
    t.check(len(lab.A.ping(lab.B, 2)) > 5, "the tunnel still works")


@test(secs=16)
def routines(t):
    """Replays and changed packets against a node with four routines"""
    lab = Lab(t, "LABC").public("C").configure({"routines": 4}).start()
    packets = record(lab, lab.A, lab.B)
    for sport in range(42000, 42006):
        t.equal(len(lab.attack(lab.B, packets, wait=0.3, sport=sport, pace=0.0002)), 0, "replies of the same node")
        t.equal(len(lab.attack(lab.C, packets, wait=0.3, sport=sport, pace=0.0002)), 0, "replies of another node")
    for name, forged in damaged(packets).items():
        t.equal(len(lab.attack(lab.B, forged, wait=0.3, pace=0.0002)), 0, f"replies to {name}")
    t.check(not re.search("Handshake message received.*" + re.escape(lab.attacker), lab.B.log()),
            "no handshake with the attacker's address")
