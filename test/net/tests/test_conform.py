"""Real traffic of real nodes, read with the suite's own decoder."""
import collections
import time

import observer
import wire
from harness import test
from lab import PORT, Lab


def talk(lab, a, b, bulk=0):
    """Traffic in both directions, all sizes, a quiet phase, and a clean end."""
    t = lab.t
    lab.start()
    t.need(lab.connected(a, b), "the nodes reach each other")
    one = a.ping_background(b, 7, 0.02, 200)
    two = b.ping_background(a, 7, 0.02, 700)
    for size in (0, 1, 20, 500, 1000, 1200, 1272):
        # Pings below 16 bytes carry no time, so ping prints none and the capture counts them.
        a.sh(f"timeout -s INT 0.7 ping -n -i 0.1 -s {size} {b.vpn}", False)
    t.check(len(one.join()) > 250 and len(two.join()) > 250, "pings in both directions during 7 s")
    if bulk:
        b.serve()
        t.equal(a.transfer(b, bulk), "ok", f"TCP transfer of {bulk} bytes")
    time.sleep(6)  # keepalives, tunnel tests
    for n in lab.nodes.values():
        n.stop()
    lab.capture.stop()
    return lab.capture.packets


def judge(lab, packets, minimum=700):
    t = lab.t
    observer.check_stranger(t, packets, minimum)
    decoded = observer.check_datagrams(t, lab, packets)
    seen = observer.kinds(decoded)
    t.note(datagrams=len(packets), kinds=dict(seen), lost_by_capture=lab.capture.dropped)
    # What did not occur was not tested either.
    for kind in ("handshake1", "handshake2", "decoy", "lighthouse", "close"):
        t.check(seen[kind], f"the traffic contains a packet of kind {kind}")
    return decoded, seen


def check_sizes(t, decoded, src, dst, extra, form):
    """Tunnel data does not grow: ping size + 28 for ICMP and IP + 32 for Nebula, + 32 if relayed."""
    have = collections.Counter(len(p.data) for p, d in decoded
                               if p.src == src and p.dst == dst and d.form == form)
    for size in (0, 1, 20, 200, 500, 1000, 1200, 1272):
        t.check(have[size + 60 + extra] >= 3, f"{form} packets of {size + 60 + extra} bytes for pings of {size}")


@test(secs=20)
def direct(t):
    """Direct tunnels: every field of every datagram, nothing visible to strangers"""
    lab = Lab(t)
    decoded, _ = judge(lab, talk(lab, lab.A, lab.B))
    t.equal(lab.capture.dropped, 0, "datagrams missed by the capture")
    check_sizes(t, decoded, lab.A.addr, lab.B.addr, 0, "data")
    # Nobody punches towards the lighthouse, so all decoys before the handshake are junk.
    first = observer.check_bursts(t, [x for x in decoded if x[0].time < decoded[0][0].time + 4],
                                  lab.A.addr, lab.L.addr)
    t.check(first, "the first contact with the lighthouse was captured")


@test(secs=20)
def relayed(t):
    """Traffic through a relay: both legs have nothing in common and look like direct traffic"""
    lab = Lab(t, "LARB", isolated="AB")
    decoded, seen = judge(lab, talk(lab, lab.A, lab.B))
    direct = [p for p, d in decoded if {p.src, p.dst} == {lab.A.addr, lab.B.addr} and d.form == "data"]
    t.equal(len(direct), 0, "data packets that did not take the relay")
    for a, b in ((lab.A, lab.R), (lab.R, lab.B)):
        check_sizes(t, decoded, a.addr, b.addr, 32, "relayed")
    t.check(seen["relayed handshake"] >= 4, "a handshake went through the relay, on both legs")
    t.check(seen["control"] >= 2, "control packets set up the relay")
    # The same Nebula packet leaves A and R. Only the key shows that they belong together.
    legs = [{d.plain[16:]: p.data for p, d in decoded if d.form == "relayed" and p.src == n.addr
             and p.dst == m.addr} for n, m in ((lab.A, lab.R), (lab.R, lab.B))]
    # The last 16 bytes are the relay's own tag, which differs on each leg.
    legs = [{k[:-16]: v for k, v in leg.items()} for leg in legs]
    common = [(legs[0][k], legs[1][k]) for k in legs[0] if k in legs[1]]
    t.check(len(common) > 200, f"packets seen on both legs: {len(common)}")
    same = sum(x[i:i + 8] == y[i:i + 8] for x, y in common for i in range(0, len(x) - 7, 8))
    t.equal(same, 0, "blocks of 8 bytes that are equal on both legs")


@test(secs=20)
def ipv6(t):
    """IPv6 between the nodes, direct"""
    lab = Lab(t, family=6)
    decoded, _ = judge(lab, talk(lab, lab.A, lab.B))
    check_sizes(t, decoded, lab.A.addr, lab.B.addr, 0, "data")


@test(secs=20)
def ipv6_relayed(t):
    """IPv6 between the nodes, through a relay"""
    lab = Lab(t, "LARB", family=6, isolated="AB")
    _, seen = judge(lab, talk(lab, lab.A, lab.B))
    t.check(seen["relayed"] > 200, "data went through the relay")


@test(secs=24, cost=3)
def routines(t):
    """Four routines, direct, with a checked TCP transfer"""
    lab = Lab(t).configure({"routines": 4})
    judge(lab, talk(lab, lab.A, lab.B, bulk=8_000_000), 5000)


@test(secs=24, cost=3)
def routines_relayed(t):
    """Four routines, through a relay, with a checked TCP transfer"""
    lab = Lab(t, "LARB", isolated="AB").configure({"routines": 4})
    judge(lab, talk(lab, lab.A, lab.B, bulk=5_000_000), 5000)


@test(secs=24, cost=3)
def offloads(t):
    """UDP and tun offloads, direct, with a checked TCP transfer"""
    lab = Lab(t).configure({"listen": {"udp_offloads": True}, "tun": {"use_offloads": True}})
    judge(lab, talk(lab, lab.A, lab.B, bulk=12_000_000), 5000)
    t.note(segmented=lab.capture.segmented)
    t.check(lab.capture.segmented > 100, "precondition: the kernel received several datagrams at once")


@test(secs=24, cost=3)
def offloads_relayed(t):
    """UDP and tun offloads with four routines, through a relay"""
    lab = Lab(t, "LARB", isolated="AB").configure(
        {"routines": 4, "listen": {"udp_offloads": True}, "tun": {"use_offloads": True}})
    judge(lab, talk(lab, lab.A, lab.B, bulk=5_000_000), 5000)


DEAD = 50


def dead_peers(lab, node, count=DEAD):
    """Peers whose address exists but does not answer, all in the attacker's namespace."""
    lab.ip("X", [f"addr add 198.51.100.{i}/32 dev e0" for i in range(1, count + 1)])
    node.sh("ip route add 198.51.100.0/24 dev e0")
    lab.inside("X", lambda: lab.sink(PORT))
    return {f"10.20.30.{100 + i}": [f"198.51.100.{i}:{PORT}"] for i in range(1, count + 1)}


@test(secs=16)
def distributions(t):
    """Padding, decoy sizes and decoy counts are evenly distributed, copies have nothing in common"""
    lab = Lab(t, "L")
    lab.L.config["static_host_map"] = hosts = dead_peers(lab, lab.L)
    lab.start()
    since = time.time()
    lab.L.sh("sh -c '" + " ".join(f"ping -c 1 -W 1 {h} >/dev/null &" for h in hosts) + " wait'", False)
    time.sleep(8)
    packets = lab.capture.select(src=lab.L.addr, since=since)
    decoded = observer.check_datagrams(t, lab, packets)
    observer.check_stranger(t, packets, 400)
    observer.check_padding(t, decoded, minimum=300)
    observer.check_decoy_sizes(t, decoded, minimum=110)
    observer.check_retransmissions(t, decoded, minimum=DEAD - 5)
    counts = []
    for h in hosts.values():
        counts += observer.check_bursts(t, decoded, lab.L.addr, h[0].split(":")[0])
    t.check(len(counts) >= DEAD - 2, f"bursts captured: {len(counts)}")
    spread = [counts.count(n) for n in range(2, 6)]
    chi = observer.chi_square(spread, len(counts) / 4)
    t.note(bursts=dict(zip(range(2, 6), spread)), chi_square=round(chi, 1))
    t.check(chi < 30.7, f"numbers of decoys per burst are not evenly distributed: {spread}")


@test(secs=16)
def other_settings(t):
    """Other values of junk, padding_max and max_datagram take effect, also after a reload"""
    lab = Lab(t, "L")
    lab.L.config["static_host_map"] = hosts = dead_peers(lab, lab.L)
    bok = {"max_datagram": 700, "padding_max": 40,
           "junk": {"count_min": 7, "count_max": 7, "size_min": 600, "size_max": 610}}
    lab.L.config["bok"].update(bok)
    lab.start()

    def burst(names, settings):
        since = time.time()
        for h in names:
            lab.L.sh(f"ping -c 1 -W 0.1 {h}", False)
        time.sleep(6.5)
        packets = lab.capture.select(src=lab.L.addr, since=since)
        decoded = observer.check_datagrams(t, lab, packets, settings=settings)
        for h in names:
            t.check(observer.check_bursts(t, decoded, lab.L.addr, hosts[h][0].split(":")[0], settings),
                    f"a burst to {h}")
        observer.check_padding(t, decoded, settings, minimum=20)

    names = list(hosts)
    burst(names[:8], observer.Settings(bok))
    bok = {"max_datagram": 1452, "padding_max": 1024,
           "junk": {"count_min": 0, "count_max": 0, "size_min": 52, "size_max": 52}}
    lab.L.config["bok"].update(bok)
    lab.L.reload()
    burst(names[10:18], observer.Settings(bok))


@test(secs=48, cost=0)
def burst_interval(t):
    """Junk comes again after more than 30 quiet seconds, and not before"""
    lab = Lab(t, "L")
    lab.L.config["static_host_map"] = hosts = dead_peers(lab, lab.L, 3)
    lab.start()
    early, late, busy = hosts
    start = time.monotonic()
    for h in (early, late):
        lab.L.sh(f"ping -c 1 -W 0.1 {h}", False)
    # Handshakes to this one never pause for long, so junk must not return.
    ping = lab.L.ping_background(busy, 43, 1)
    # Nebula sends copies for about 5.5 s, the interval counts from the last one.
    time.sleep(max(0, start + 5.6 + 22 - time.monotonic()))
    lab.L.sh(f"ping -c 1 -W 0.1 {early}", False)
    time.sleep(max(0, start + 5.6 + 34 - time.monotonic()))
    lab.L.sh(f"ping -c 1 -W 0.1 {late}", False)
    ping.join()
    decoded = observer.check_datagrams(t, lab, lab.capture.select(src=lab.L.addr))
    found = {h: observer.check_bursts(t, decoded, lab.L.addr, hosts[h][0].split(":")[0]) for h in hosts}
    t.note(bursts=list(found.values()))
    t.equal([len(found[h]) for h in (early, late, busy)], [1, 2, 1], "bursts after 22 s, 34 s, and without pause")


@test(secs=14)
def large_handshake(t):
    """Handshakes above max_datagram go without padding, above the MTU in fragments"""
    lab = Lab(t)
    for node, name in ((lab.A, "large-alpha"), (lab.B, "huge-bravo")):
        node.config["pki"].update(cert=f"{t.pki}/{name}.crt", key=f"{t.pki}/{name}.key")
    lab.start()
    t.check(lab.connected(lab.A, lab.B), "the tunnel works")
    time.sleep(0.3)
    decoded = observer.check_datagrams(t, lab, lab.capture.packets)
    sizes = {n.name: sorted({len(d.plain) for p, d in decoded if p.src == n.addr and d.form == "packet"
                             and d.type == wire.HANDSHAKE}) for n in (lab.A, lab.B)}
    t.note(handshakes=sizes, fragments=max(p.fragments for p, _ in decoded))
    t.check(max(sizes["A"], default=0) > 1232 - 52, "precondition: A's handshake exceeds max_datagram")
    t.check(max(sizes["B"], default=0) > 1500, "precondition: B's handshake exceeds the MTU")
    t.check(any(p.fragments > 1 for p, _ in decoded), "fragments were captured")
