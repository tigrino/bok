"""Shows that the checks of this suite can fail: the same scenarios with plain Nebula, and
with deliberately broken input."""
import os
import random
import re
import time

import harness
import observer
import test_attack as attack
import wire
from harness import test
from lab import PORT, Lab, gap


@test(secs=14)
def observer_direct(t):
    """Plain Nebula shows every mark that the observer looks for"""
    lab = Lab(t, plain=True).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    lab.A.ping(lab.B, 5, 0.02, 200)
    dead = time.time()
    lab.B.kill()
    lab.A.ctl("close-tunnel", lab.B.vpn, "-local-only")
    lab.A.ping(lab.B, 3, 0.5)
    lab.capture.stop()  # the nodes still send, and all counts must refer to the same packets
    marks = observer.stranger(lab.capture.packets)
    t.note(**{k.replace(" ", "_"): v for k, v in marks.items()}, datagrams=len(lab.capture.packets))
    t.equal(marks["nebula header"] + sum(len(p.data) <= 1 for p in lab.capture.packets),
            len(lab.capture.packets), "every datagram of plain Nebula is recognised")
    for mark in ("certificate name", "shorter than 52 bytes", "identical datagram", "repeated block", "biased bits"):
        t.check(marks[mark] > 0, f"the observer finds: {mark}")
    t.check(lab.capture.select(since=dead), "precondition: handshakes to the dead node")
    t.equal(lab.decode(lab.capture.packets), [], "datagrams of plain Nebula that pass as Bok")


@test(secs=14)
def observer_relay(t):
    """Plain Nebula shows inner headers and equal bytes on both legs of a relay"""
    lab = Lab(t, "LARB", isolated="AB", plain=True).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    lab.A.ping(lab.B, 4, 0.02, 200)
    marks = observer.stranger(lab.capture.select((lab.A.addr, lab.B.addr, lab.R.addr), (lab.A.addr, lab.B.addr, lab.R.addr)))
    t.note(**{k.replace(" ", "_"): v for k, v in marks.items()})
    t.check(marks["inner nebula header"] > 200 and marks["repeated block"] > 100, "the observer finds relayed packets")


class Fake:
    """Collects failures instead of reporting them."""

    def __init__(self):
        self.failures = []

    check = harness.T.check
    equal = harness.T.equal
    need = harness.T.need
    checks = 0

    def note(self, **_):
        pass


@test(secs=3, namespace=False)
def datagram_checks(t):
    """Each rule for datagrams finds a datagram that breaks it"""
    from capture import Datagram
    key, now = wire.Key(), time.time()

    class FakeLab:
        nodes = {}
    FakeLab.key = key
    dest = wire.dest_hash("192.0.2.2", PORT)
    hs, data = wire.header(0, counter=1) + os.urandom(300), wire.header(1, 5, 6) + os.urandom(80)

    def failures(*datagrams):
        f = Fake()
        packets = [Datagram(now, "192.0.2.1", PORT, "192.0.2.2", PORT, d) for d in datagrams]
        observer.check_datagrams(f, FakeLab, packets)
        return f.failures
    good = [key.seal(hs, dest, now, padding=512), key.mask(data), key.seal(b"", dest, now, kind=2, padding=12)]
    t.equal(failures(*good), [], "correct datagrams")
    nonce = os.urandom(24)
    for name, bad in (("no encryption", [hs]), ("another key", [wire.Key().mask(data)]), ("time", [key.seal(hs, dest, now - 9)]),
                      ("destination", [key.seal(hs, dest + 1, now)]), ("padding not zero", [key.seal(hs, dest, now, padding=b"\0\1")]),
                      ("too much padding", [key.seal(hs, dest, now, padding=513)]),
                      ("above max_datagram", [key.seal(hs + bytes(700), dest, now, padding=200)]),
                      ("sealed data", [key.seal(data, dest, now)]), ("small decoy", [key.seal(b"", dest, now, kind=2, padding=11)]),
                      ("large decoy", [key.seal(b"", dest, now, kind=2, padding=461)]), ("kind", [key.seal(hs, dest, now, kind=3)]),
                      ("reserved", [key.seal(hs, dest, now, reserved=1)]), ("relayed body in clear",
                       [key.mask(wire.header(1, 5, 6, 1) + data, relayed=False)]),
                      ("nonce used twice", [key.seal(hs, dest, now, nonce=nonce), key.seal(hs, dest, now, padding=3, nonce=nonce)])):
        t.equal(len(failures(*bad)), 1, f"finds: {name}")


@test(secs=3, namespace=False)
def statistics(t):
    """The statistical checks accept even distributions and reject others"""
    rng = random.Random(3)
    size = 300
    for _ in range(50):
        t.check(observer.ks_uniform([(rng.randint(0, 512), 512) for _ in range(size)]) < observer.KS_LIMIT, "even values")
    for name, draw in (("always the maximum", lambda: 512), ("always zero", lambda: 0),
                       ("steps of 128", lambda: rng.randrange(5) * 128),
                       ("half of the range", lambda: rng.randint(0, 256)),
                       ("the smaller of two", lambda: min(rng.randint(0, 512), rng.randint(0, 512)))):
        t.check(observer.ks_uniform([(draw(), 512) for _ in range(size)]) > observer.KS_LIMIT, f"rejects: {name}")
    even = [os.urandom(100) for _ in range(500)]
    t.check(observer.bit_bias(even) < observer.SIGMA, "random bits")
    t.check(observer.bit_bias([bytes([b[0] & 0x7F | (rng.random() < 0.8) << 7]) + b[1:] for b in even]) > observer.SIGMA,
            "one bit that is set in 80% of the packets")
    t.equal(observer.repeated_blocks(even), 0, "random packets share no block")
    t.equal(observer.repeated_blocks(even[:20] + [b"xyz" + even[3][20:60] + b"x"]), 1, "finds a shifted copy of 40 bytes")


@test(secs=2, namespace=False)
def secret_search(t):
    """The search for secrets finds a key in every usual notation, and Nebula's keys"""
    import base64
    k = wire.Key()
    t.add_key(k)
    for name, text in (("key line", k.text), ("without prefix", k.text[5:]), ("without padding", k.text[5:-1]),
                       ("first part only", k.text[:20]), ("hex", k.secret.hex()), ("upper case hex", k.secret.hex().upper()),
                       ("half of the hex digits", k.secret.hex()[:32]), ("Go bytes", str(list(k.secret)).replace(",", "")),
                       ("Go syntax", "[]byte{" + ", ".join(f"0x{b:x}" for b in k.secret) + "}"),
                       ("K_outer", k.outer.hex()), ("K_inner", base64.b64encode(k.inner).decode()), ("K_seal", k.seal_key.hex())):
        t.check(harness.find_secrets(t.secrets, f"level=INFO {text} end".encode()), f"finds: {name}")
    t.check(harness.find_secrets(t.secrets, b"xx" + k.secret), "finds: raw bytes")
    t.equal(harness.find_secrets(t.secrets, f"keys=[{k.fingerprint}]".encode()), [], "a fingerprint is no secret")


@test(secs=1, namespace=False)
def race_reports(t):
    """Races of Bok are told apart from races inside Nebula"""
    from lab import races

    def report(one, two):
        return ("==================\nWARNING: DATA RACE\nWrite at 0x1 by goroutine 5:\n  runtime.slicecopy()\n      x.go:1 +0x1\n"
                f"  {one}()\n      a.go:1 +0x1\n  main.main()\n      m.go:1 +0x1\n\nPrevious read at 0x1 by goroutine 6:\n  {two}()\n"
                "      b.go:2 +0x2\n\nGoroutine 5 (running) created at:\n  main.run()\n      m.go:2 +0x2\n==================\n")
    nebula, bok = "github.com/slackhq/nebula.(*Interface).run", "github.com/tigrino/bok/internal/transport.(*conn).WriteTo"
    for one, two, ours in ((nebula, nebula, False), (bok, nebula, True), (nebula, bok, True), (nebula, "main.node", True)):
        t.equal([r[0] for r in races("line\n" + report(one, two) + "line\n")], [ours], f"race between {one} and {two}")
    t.equal(len(list(races(report(bok, bok) * 3))), 3, "several reports")


@test(secs=20)
def attacks(t):
    """Plain Nebula answers replays, changed and invented packets"""
    lab = Lab(t, "LABC", plain=True).start()
    packets = attack.record(lab, lab.A, lab.B)
    count = {"same node": len(lab.attack(lab.B, packets)), "other node": len(lab.attack(lab.C, packets)),
             "other node again": len(lab.attack(lab.C, packets))}
    for name, forged in {**attack.damaged(packets), **attack.invented()}.items():
        count[name] = len(lab.attack(lab.B, forged, wait=0.5))
    lab.B.kill()
    lab.B.start()
    count["after a restart"] = len(lab.attack(lab.B, packets))
    t.note(**{k.replace(" ", "_"): v for k, v in count.items()})
    for name in ("other node", "other node again", "changed header bit", "Nebula tunnel data", "after a restart"):
        t.check(count[name] > 0, f"plain Nebula replies: {name}")


@test(secs=22)
def foreign_recv_error(t):
    """With plain Nebula, the errors of another node interrupt a tunnel"""
    lab = Lab(t, "LABC", plain=True).start()
    result = attack.harvest(lab, lab.C)
    t.note(**result)
    t.check(result["replies"] > 0 and result["new handshakes"] > 0, "the attack works against plain Nebula")


@test(secs=14)
def recovery(t):
    """Plain Nebula recovers from a crash within about a second, so the measurement works"""
    lab = Lab(t, plain=True).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    ping = lab.A.ping_background(lab.B, 9, 0.1)
    time.sleep(3)
    lab.B.kill()
    time.sleep(0.2)
    lab.B.start()
    g = gap(ping.join())
    t.note(interruption=round(g, 1))
    t.check(0.2 < g < 4, f"interruption of {g:.1f} s")


@test(secs=4)
def stats_path(t):
    """Plain Nebula panics with the values that Bok refuses"""
    from test_config import BAD_STATS_PATHS
    lab = Lab(t, "L", plain=True)
    for bad in BAD_STATS_PATHS:
        lab.L.config["stats"] = {"type": "prometheus", "listen": "127.0.0.1:9100", "interval": "1s", "path": bad}
        lab.L.start(wait=False)
        try:
            code = lab.L.proc.wait(4)
        except Exception:
            code = None
            lab.L.kill()
        t.check(code not in (None, 0) and "panic" in lab.L.log(), f"path {bad!r}: exit code {code}")
        os.unlink(lab.L.log_path)


@test(secs=6)
def wrong_clock(t):
    """clock.py changes the wall clock of an unmodified node, also while it runs"""
    lab = Lab(t, "L", plain=True)
    lab.L.offset = 5000
    lab.start()

    def shown():
        since = len(lab.L.log())
        lab.L.ctl("reload")
        stamp = re.search(r"time=(\S+)", lab.L.log()[since:])[1]
        import datetime
        return datetime.datetime.fromisoformat(stamp).timestamp() - time.time()
    t.check(abs(shown() - 5000) < 2, "a clock that is ahead")
    lab.L.set_clock(-300)
    t.check(abs(shown() + 300) < 2, "after a step back")


@test(secs=1, namespace=False)
def readme(t):
    """The table in test/README.md names every test, and only tests that exist"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../README.md")
    with open(path) as f:
        text = f.read()
    named = set(re.findall(r"`([a-z]+\.[a-z_0-9]+)`", text))
    groups = {n.split(".")[0] for n in harness.TESTS}
    named = {n for n in named if n.split(".")[0] in groups and not n.startswith("bok.")}
    t.equal(sorted(named - set(harness.TESTS)), [], "tests in the README that do not exist")
    t.equal(sorted(set(harness.TESTS) - named), [], "tests that the README does not mention")
