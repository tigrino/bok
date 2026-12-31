"""Updates on a lighthouse (DESIGN 17.6 to 17.8): the directory, the answers, the report. The nodes that ask are the suite's
own (lib/peer.py), so they can ask for anything."""
import contextlib
import hashlib
import io
import json
import os
import random
import re
import shutil
import threading
import time

import names
import updates
import wire
from enroll import Authority, x25519
from harness import Abort, test
from library import Host, base_config, pki_texts
from names import ZEROS
from test_config import BOK_LINE, KEYED, Checker
from test_names import CA, Net
from test_names_node import Judge
from test_reload import yaml_head
from test_updates_tool import FETCH, MODEL
from updates import FIELDS, NUMBERS, package, question, stamp

NOTHING = (0, ZEROS, 0, b"")


class Post:
    """A lighthouse that hands out the packages in /run/updates."""

    def __init__(self, t, nodes="L", directory=True, net=None, node=None, environment=None, **options):
        self.t, self.net = t, net or Net(t, nodes, **options)
        self.lab = self.net.lab
        self.n = node or self.lab.L
        self.dir = f"/run/updates-{self.n.name}"
        os.makedirs(self.dir)
        if directory:
            self.n.config["bok_updates"] = {"directory": self.dir}
        self.count = 0

    def phone(self, name="phone1.bok", number=7, groups=("phones",), **options):
        """A certificate of a phone."""
        return self.net.issue(name, [f"10.20.30.{number}/24"], groups=groups, **options)

    def package(self, c, created=None, ca=None, size=None, cert=None, **options):
        """A package for the owner of a certificate, on demand with exactly size bytes."""
        config = json.dumps({**base_config(), **FETCH}) + "\n"
        keys = [self.lab.key.secret]
        raw = package(ca or self.net.ca, c.public, keys, config, cert=cert or c, created=created, **options)
        if size and size > len(raw):
            raw = package(ca or self.net.ca, c.public, keys, config + "#" * (size - len(raw)), cert=cert or c, created=created, **options)
        return raw

    def put(self, raw, name=None):
        """As the administrator is told to: under another name first."""
        self.count += 1
        name = name or f"{self.count}.update"
        with open(f"{self.dir}/{name}.new", "wb") as f:
            f.write(raw)
        os.rename(f"{self.dir}/{name}.new", f"{self.dir}/{name}")
        return raw

    def clear(self):
        for f in os.listdir(self.dir):
            p = f"{self.dir}/{f}"
            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)

    def start(self):
        self.n.start()
        return self

    def reload(self, code=0, what="reload"):
        """bok ctl reload with the configuration as it is now. Returns the new part of the log."""
        since = len(self.n.log())
        self.n.write()
        r = self.n.ctl("reload")
        self.t.equal(r.returncode, code, f"{what}: exit code of the reload: {(r.out + r.err).strip()[-200:]!r}")
        time.sleep(0.1)
        return self.n.log()[since:]

    def report(self):
        r = self.n.ctl("bok-updates", "-json")
        self.t.need(r.returncode == 0, f"bok ctl bok-updates -json: {r.out}{r.err}")
        return json.loads(r.out)

    def visit(self, cert, **options):
        """A node with a tunnel to the lighthouse."""
        p = self.net.peer(cert, **options)
        p.tunnel = p.connect(self.n)
        self.t.need(p.tunnel, f"{cert.name} has a tunnel to the lighthouse")
        p.ask = lambda message: self.ask(p, message)
        return p

    def ask(self, p, message):
        """The answer to one message, or None."""
        seen = len(p.got(p.tunnel, wire.CONTROL, 0xB0))
        p.send_names(p.tunnel, message)
        self.t.need(p.alive(p.tunnel, 5), "the tunnel still works")
        got = p.got(p.tunnel, wire.CONTROL, 0xB0)[seen:]
        self.t.check(len(got) <= 1, "at most one answer to a message")
        return got[0][1] if got else None

    def gets(self, p, want, what, **fields):
        """What a node gets that asks as a phone does."""
        result, got, count = updates.fetch(p.ask, size=updates.draw(1100), **fields)
        self.t.check((result, got) == (("done", want) if want else ("nothing", None)), f"{what}: expected {'a package of %d bytes' % len(want) if want else 'nothing'}, got {result}, {got and len(got)} bytes")
        return count


def fields(raw):
    """The interesting part of an answer."""
    m = names.parse_message(raw)
    return (m.offset, m.digest, m.length, m.part) if m else None


# --- answers, section 17.8 ---

def judge_answers(t, ask, data, lengths=1101):
    """Every kind of question to a lighthouse with the package data for the node that asks."""
    created, digest = int.from_bytes(data[40:44], "big"), hashlib.sha256(data).digest()
    rng, checks = random.Random(5), 0

    def one(what, want, **options):
        nonlocal checks
        q = question(**options)
        got = ask(q)
        checks += 1
        if want is None:
            return t.equal(got, None, f"{what}: no answer")
        m = names.parse_message(got) if got else None
        if not t.check(m is not None, f"{what}: an answer"):
            return None
        t.check(len(got) <= len(q), f"{what}: {len(got)} bytes for a question of {len(q)}")
        t.equal((m.version, m.kind, m.number), (1, 4, q[2:10]), f"{what}: version, kind and number")
        return t.equal(fields(got), want, what)
    for n in sorted({*range(50, 90), 126, 350, 600, lengths - 1, *(rng.randrange(63, lengths) for _ in range(20))}):
        q = question(size=n)
        got = ask(q)
        checks += 1
        t.check(got is None and n < FIELDS or got and len(got) <= n, f"a question of {n} bytes: {len(got or b'')} bytes")
        if n >= FIELDS:
            t.equal(got and fields(got), (0, digest, len(data), data[:n - 50]), f"the first question with {n} bytes")
    for n in (300, 1100):
        room = n - 50
        for offset in (1, 100, len(data) - 1, len(data) - room, len(data) // 2):
            one(f"offset {offset}, {n} bytes", (offset, digest, len(data), data[offset:offset + room]), offset=offset, digest=digest, size=n)
        for offset in (len(data), len(data) + 1, 2**32 - 1):
            one(f"offset {offset}", (offset, digest, len(data), b""), offset=offset, digest=digest, size=n)
        one("the hash of the package and offset 0", (0, digest, len(data), b""), digest=digest, size=n)
        one("another hash with an offset", (0, digest, len(data), data[:room]), offset=700, digest=b"x" * 32, size=n)
    for seen, new in ((created - 1, True), (created, False), (created + 1, False), (2**31, False), (2**32 - 1, False), (0, True)):
        one(f"seen {seen - created:+}", (0, digest, len(data), data[:250]) if new else NOTHING, seen=seen)
        one(f"seen {seen - created:+}, in the middle of a transfer", (500, digest, len(data), data[500:750]) if new else NOTHING, seen=seen, offset=500, digest=digest)
    for used in (0, created, 2**32 - 1):
        one(f"used {used}", (0, digest, len(data), data[:250]), used=used)
    for problem in (*NUMBERS.values(), 7, 15, 21, 255):
        one(f"problem {problem}", (0, digest, len(data), data[:250]), problem=problem, when=created)
    for version, kind in ((0, 3), (2, 3), (255, 3), (1, 4), (1, 5), (1, 0), (1, 255)):
        one(f"version {version}, kind {kind}", None, version=version, kind=kind)
    # The zeros behind the fields are ignored.
    q = question(size=400)
    got = ask(q[:63] + os.urandom(337))
    t.equal(got and fields(got), (0, digest, len(data), data[:350]), "random bytes behind the fields")
    return checks


@test(secs=12)
def answers(t):
    """A lighthouse answers each kind of question as section 17.8 says, never with more bytes, and survives nonsense"""
    h = Post(t)
    phone = h.phone()
    data = h.put(h.package(phone, size=3000))
    h.start()
    p = h.visit(phone)
    t.note(checks=judge_answers(t, p.ask, data))
    counts = [h.gets(p, data, "a complete transfer") for _ in range(10)]
    t.check(all(3 <= c <= 7 for c in counts), f"questions for {len(data)} bytes: {counts}")
    before, rng = h.n.memory() if not t.bok.endswith(".py") else 0, random.Random(4)
    for i in range(5000):
        raw = bytearray(rng.choice((question(size=300), question(size=rng.randrange(120)), rng.randbytes(rng.randrange(200)), question(offset=rng.randrange(2**32), digest=hashlib.sha256(data).digest()))))
        for _ in range(rng.randrange(3)):
            if raw:
                raw[rng.randrange(len(raw))] = rng.randrange(256)
        p.send_names(p.tunnel, bytes(raw))
        if i % 200 == 0:
            p.alive(p.tunnel)
    t.check(p.alive(p.tunnel, 10), "the lighthouse works after 5000 random messages")
    if before:
        t.check(h.n.memory() - before < 40, f"memory grew by {h.n.memory() - before:.0f} MiB")
    h.gets(p, data, "the same package afterwards")
    t.equal(h.n.grep("level=(ERROR|WARN).*(question|message|update)"), [], "no log entry for nonsense")


@test(secs=12)
def who_gets_what(t):
    """Only the key in the certificate counts: another certificate for the same key gets the package, everybody else learns nothing"""
    h = Post(t)
    phone, other, stranger = h.phone(), h.phone("phone2.bok", 8), h.phone("visitor.bok", 9)
    data, second = h.put(h.package(phone, size=2000)), h.put(h.package(other))
    # A new certificate for the same key, also with another name and address.
    renewed = h.net.ca.issue("phone1.bok", phone.public, networks=["10.20.30.7/24"], groups=["x"])
    moved = h.net.ca.issue("thief.bok", phone.public, networks=["10.20.30.66/24"])
    for c in (renewed, moved):
        h.net.keys[c.raw] = h.net.keys[phone.raw]
    v1 = h.net.version1(phone)
    h.start()
    for what, c, want in (("the phone", phone, data), ("another phone", other, second), ("a node without a package", stranger, None), ("a new certificate for the same key", renewed, data), ("the same key under another name", moved, data),
                          ("a certificate of version 1 for the same key", v1, data)):
        p = h.visit(c)
        h.gets(p, want, what)
        if want is None:
            # Whoever knows hash and length of a foreign package gets nothing out of the lighthouse with them.
            for offset in (0, 1, 500):
                q = question(offset=offset, digest=hashlib.sha256(data).digest(), size=1100)
                t.equal(fields(p.ask(q)), NOTHING, f"{what}, with the hash of a foreign package and offset {offset}")
        # The list of names is still there on the same way.
        raw = p.ask(names.request())
        t.check(raw and raw[:2] == b"\1\2", f"{what}: a request for the names is answered as before") if not t.bok.endswith(".py") else None
        p.close()


@test(secs=8)
def without_directory(t):
    """A lighthouse without the section, or without directory, answers every question with nothing new, and says so in the report"""
    h = Post(t, directory=False)
    phone = h.phone()
    raw = h.put(h.package(phone))
    for what, section in (("no section", None), ("an empty section", {})):
        if section is not None:
            h.n.config["bok_updates"] = section
        h.start()
        p = h.visit(phone)
        for options in ({}, {"offset": 100, "digest": b"x" * 32}, {"seen": 5, "problem": 3, "when": 7}):
            got = p.ask(question(**options))
            t.equal(got and fields(got), NOTHING, f"{what}: the answer to {options}")
        r = h.report()
        t.equal((r["directory"], r["files"], [(n["name"], n["offered"], n["problem"]) for n in r["nodes"]]), (None, [], [("phone1.bok", None, "unreached")]), f"{what}: the report")
        t.check(r["since"], f"{what}: since is known")
        t.check(h.n.ctl("bok-updates").out.startswith("packages: no directory"), f"{what}: the first line of the text")
        p.close()
        h.n.stop()
    # A directory that appears with a reload.
    h.start()
    p = h.visit(phone)
    h.gets(p, None, "before the reload")
    h.n.config["bok_updates"] = {"directory": h.dir}
    log = h.reload(what="with a directory")
    t.check(re.search(r'level=INFO msg="Updates are handed out".*packages=1', log), f"the log: {log[-400:]!r}")
    h.gets(p, raw, "after the reload")
    del h.n.config["bok_updates"]
    h.reload(what="without the section again")
    h.gets(p, None, "after the section was removed")


# --- directory, section 17.7 ---

@test(secs=14)
def directory(t):
    """Each kind of unusable file is reported and makes the reload fail, while all other packages are handed out. What does not end in .update does not count"""
    h = Post(t)
    phone, other = h.phone(), h.phone("phone2.bok", 8)
    good = h.put(h.package(phone), "good.update")
    h.start()
    p, q = h.visit(phone), h.visit(other)
    stranger, now = Authority("other-net"), int(time.time())
    base = h.package(other)
    path = h.dir

    def raw(content):
        return lambda name: h.put(content, name)
    rows = [("empty", raw(b"")), ("text", raw(b"hello\n")), ("cut off", raw(base[:150])), ("one byte missing", raw(base[:-1])), ("one byte more", raw(base + b"\0")), ("a changed byte", raw(base[:100] + bytes([base[100] ^ 1]) + base[101:])),
            ("another version", raw(updates.resign(CA, b"bokupd2\n" + base[8:]))), ("too large", raw(h.package(other, size=65537))), ("much too large", raw(bytes(1 << 21))), ("a foreign CA", raw(package(stranger, other.public, [bytes(32)], "x", cert=other))),
            ("signed by a foreign CA in the name of the own one", raw(h.package(other, seed=stranger.seed))), ("made in 25 hours", raw(h.package(other, created=now + 25 * 3600))), ("a time in the far future", raw(h.package(other, created=2**32 - 1))),
            ("a pipe", lambda name: os.mkfifo(f"{path}/{name}")), ("a link", lambda name: os.symlink(f"{path}/hidden", f"{path}/{name}")), ("a link to nothing", lambda name: os.symlink("/nowhere", f"{path}/{name}")), ("a device", lambda name: os.symlink("/dev/zero", f"{path}/{name}"))]
    with open(f"{path}/hidden", "wb") as f:
        f.write(base)
    texts = {"a foreign CA": "not signed by a CA of this network", "made in 25 hours": "made more than a day in the future", "a time in the far future": "made more than a day in the future", "too large": "larger than 64 KiB", "much too large": "larger than 64 KiB",
             "a pipe": "not a regular file", "a link": "not a regular file", "a device": "not a regular file", "a link to nothing": "not a regular file"}
    for what, make in rows:
        make("bad.update")
        log = h.reload(1, what)
        h.gets(p, good, f"{what}: the other package")
        h.gets(q, None, f"{what}: nothing for the node of the bad file")
        r = h.report()
        t.equal(r["files"], [{"file": "bad.update", "problem": texts.get(what, "damaged")}], f"{what}: the report")
        lines = [x for x in log.splitlines() if "A file with an update cannot be used" in x]
        t.check(len(lines) == 1 and "level=WARN" in lines[0] and "bad.update" in lines[0] and "error=" in lines[0], f"{what}: the log: {lines}")
        os.unlink(f"{path}/bad.update")
    h.reload(0, "without the bad file")
    t.equal(h.report()["files"], [], "the report is empty again")
    # At the start there is only the log.
    h.put(b"hello", "bad.update")
    h.n.stop()
    h.start()
    t.check(h.n.grep("A file with an update cannot be used"), "the node starts with a bad file and logs it")
    h.gets(h.visit(phone), good, "after this start")
    os.unlink(f"{path}/bad.update")
    # Names and directories that do not count.
    os.makedirs(f"{path}/sub.update/x.update")
    os.makedirs(f"{path}/sub")
    for name in ("sub/a.update", "a.updat", "a.update.new", "a.update~", "A.UPDATE", "update", "a.update.tmp"):
        h.put(base, name)
    for name in (".hidden.update", "gr\u00fc\u00dfe / 7.update".replace("/", "-"), "a b.update"):
        h.put(base, name)
        h.reload(0, f"the name {name!r}")
        h.gets(h.visit(other), base, f"the name {name!r} counts")
        os.unlink(f"{path}/{name}")
    h.reload(0, "names that do not count")
    h.gets(h.visit(other), None, "names that do not count")
    # The directory itself.
    for what, value in (("a missing directory", "/run/nowhere"), ("a file as directory", f"{path}/good.update")):
        h.n.config["bok_updates"]["directory"] = value
        log = h.reload(1, what)
        t.check(re.search(r"level=(WARN|ERROR)", log) and [f["file"] for f in h.report()["files"]] == [value], f"{what}: a line in the log, and its path in the report")


@test(secs=8)
def newest_file(t):
    """Two files for one node: the greater time counts, whatever the names are, and the other one is reported. 23 hours ahead is allowed"""
    h = Post(t)
    phone, now = h.phone(), int(time.time())
    old, new = h.package(phone, created=now - 100), h.package(phone, created=now)
    h.start()
    p = h.visit(phone)
    for names_ in (("a.update", "b.update"), ("b.update", "a.update")):
        h.clear()
        h.put(old, names_[0])
        h.put(new, names_[1])
        h.reload(1, "two files for one node")
        h.gets(p, new, "the newer one")
        t.equal([f["file"] for f in h.report()["files"]], [names_[0]], "the older one is reported")
    h.clear()
    h.put(new, "a.update")
    h.put(new, "b.update")
    h.reload(1, "the same file twice")
    h.gets(p, new, "the package")
    t.equal(len(h.report()["files"]), 1, "one of them is reported")
    h.clear()
    ahead = h.put(h.package(phone, created=now + 23 * 3600), "a.update")
    h.reload(0, "a package 23 hours ahead")
    h.gets(p, ahead, "it is handed out")
    # An expired CA counts as well, as in the phone.
    h.clear()
    h.put(old, "a.update")
    h.reload(0, "an older package again")
    h.gets(p, old, "a lighthouse has no memory of its own")
    h.clear()
    h.reload(0, "an empty directory")
    h.gets(p, None, "nothing is left")


@test(secs=36, cost=2)
def limits(t):
    """At most 4096 files and 16 MiB: what fits is handed out, the rest is reported"""
    h = Post(t)
    phones = [h.phone(f"p{i}.bok", 20 + i) for i in range(3)]
    now = int(time.time())

    def raw(node, size=200):
        """A package that a lighthouse accepts. It cannot look into it."""
        return updates.resign(CA, updates.header(node, now, CA.cert.fingerprint) + os.urandom(size - 76))
    large = h.package(phones[0], size=65536)
    t.equal(len(large), 65536, "precondition: the largest package")
    h.put(large, "0.update")
    h.start()
    p = h.visit(phones[0])
    t.check(h.gets(p, large, "the largest package") in range(55, 100), "number of questions")
    # 4097 small ones.
    for i in range(4096):
        h.put(raw(os.urandom(32)), f"{i:05}.update")
    begun = time.monotonic()
    h.reload(1, "4097 files")
    t.note(reload_4097=round(time.monotonic() - begun, 1))
    r = h.report()
    t.equal((sum(n["offered"] is not None for n in r["nodes"]), len(r["files"])), (4096, 1), "packages and reported files")
    h.clear()
    # 258 large ones are more than 16 MiB.
    filler = raw(bytes(32), 65536)
    for i in range(258):
        h.put(updates.resign(CA, updates.header(os.urandom(32), now, CA.cert.fingerprint) + filler[76:]), f"{i:05}.update")
    h.reload(1, "258 files of 64 KiB")
    r = h.report()
    t.equal((sum(n["offered"] is not None for n in r["nodes"]), len(r["files"])), (256, 2), "16 MiB are 256 packages")
    h.clear()
    h.put(large, "0.update")
    h.reload(0, "a normal directory again")
    h.gets(p, large, "and the package")
    if not t.bok.endswith(".py"):
        t.check(h.n.memory() < 200, f"memory: {h.n.memory():.0f} MiB")


@test(secs=14)
def changing_files(t):
    """A file that is written while the lighthouse reads it, and reloads one after the other: a node gets a complete package or none"""
    h = Post(t)
    phone, now = h.phone(), int(time.time())
    versions = [h.package(phone, created=now + i, size=20000 + 100 * i) for i in range(4)]
    h.put(versions[0], "a.update")
    h.start()
    p, stop = h.visit(phone), threading.Event()

    def write():
        i = 0
        while not stop.is_set():
            i += 1
            with open(f"{h.dir}/a.update", "wb") as f:  # not as the administrator is told to
                for at in range(0, 20400, 2000):
                    f.write(versions[i % 4][at:at + 2000])
                    f.flush()
                    time.sleep(0.0005)
    w = threading.Thread(target=write)
    w.start()
    codes = {0: 0, 1: 0}
    for i in range(60):
        h.n.write()
        codes[h.n.ctl("reload").returncode] += 1
        if i % 6 == 0:
            result, got, _ = updates.fetch(p.ask)
            t.check(result == "nothing" or got in versions, f"round {i}: {result}")
    stop.set()
    w.join()
    t.note(reloads=codes)
    h.put(versions[3], "a.update")
    h.reload(0, "at the end")
    h.gets(p, versions[3], "at the end")


@test(secs=12)
def reload_applies(t):
    """While a file is unusable, the reload counts as failed but the rest is in force: block list, CAs, names, firewall. A blocked phone gets nothing"""
    h = Post(t)
    phone, other = h.phone(), h.phone("phone2.bok", 8)
    good = h.put(h.package(phone), "a.update")
    second = h.put(h.package(other), "b.update")
    h.start()
    p, q = h.visit(phone), h.visit(other)
    h.gets(p, good, "before")
    h.put(b"hello", "bad.update")
    h.n.config["pki"]["blocklist"] = [phone.fingerprint.hex()]
    h.reload(1, "a new block list and a bad file")
    before = len(p.got(p.tunnel, wire.CONTROL, 0xB0))
    end = time.monotonic() + 9
    while time.monotonic() < end:
        p.send_names(p.tunnel, question(size=300))
        time.sleep(0.5)
    got = p.got(p.tunnel, wire.CONTROL, 0xB0)[before:]
    t.check(not got or got[-1][0] < time.time() - 1, "the tunnel of a blocked phone ends within some seconds, and with it the answers")
    again = h.net.peer(phone)
    tunnel = again.connect(h.n, seconds=3)
    t.equal(tunnel and again.exchange(tunnel, question()), None, "a blocked phone gets no answer")
    h.gets(q, second, "the other phone")
    # The section with a mistake: the previous directory stays, the rest applies.
    os.unlink(f"{h.dir}/bad.update")
    h.n.config["pki"]["blocklist"] = []
    h.n.config["bok_updates"] = {"directory": "relative"}
    log = h.reload(1, "a wrong section")
    t.check(re.search(r"level=ERROR.*bok_updates", log), f"it is logged: {log[-300:]!r}")
    h.gets(q, second, "the packages of before")
    h.gets(h.visit(phone), good, "the block list applies nevertheless")
    # A CA that the lighthouse does not trust any more.
    h.n.config["bok_updates"] = {"directory": h.dir}
    new = Authority("new-net")
    fresh = new.issue("phone3.bok", x25519(key := os.urandom(32)), networks=["10.20.30.12/24"])
    h.net.keys[fresh.raw] = key
    h.put(package(new, fresh.public, [bytes(32)], "x", cert=fresh), "c.update")
    h.reload(1, "a package of a CA that is not known yet")
    t.write("both.crt", CA.cert.pem + new.cert.pem)
    h.n.config["pki"]["ca"] = t.path("both.crt")
    h.reload(0, "with the new CA")
    result = updates.fetch(h.visit(fresh).ask)
    t.equal((result[0], h.report()["files"]), ("done", []), "the package signed by the new CA")


# --- report ---

@test(secs=14)
def report(t):
    """bok ctl bok-updates: every field of the JSON form after different questions, the order, and the text form"""
    h = Post(t)
    now = int(time.time())
    one, two, three, four = (h.phone(n, i) for n, i in (("phone1.bok", 7), ("phone2.bok", 8), ("visitor", 9), ("a \x1b[31m red", 11)))
    h.put(h.package(one, created=now - 50), "one.update")
    h.put(h.package(two, created=now - 40), "two.update")
    silent = os.urandom(32)
    h.put(updates.resign(CA, updates.header(silent, now - 30, CA.cert.fingerprint) + bytes(150)), "silent.update")
    h.start()
    peers = {c.name: h.visit(c) for c in (one, two, three, four)}
    asked = {}

    def ask(c, **options):
        t.check(peers[c.name].ask(question(**options)), f"an answer for {c.name}")
        asked[c.name] = time.time()

    def entry(r, c):
        found = [n for n in r["nodes"] if n["key"] == c.public.hex()]
        return found[0] if t.check(len(found) == 1, f"one entry for {c.name!r}") else {}
    r = h.report()
    t.check(r["since"] in [stamp(time.time() - d) for d in range(8)], f"since: {r['since']}")
    t.equal((sorted(r), r["directory"], r["files"], len(r["nodes"])), (["directory", "files", "nodes", "since"], h.dir, [], 3), "before any question: one entry for each package")
    e = next(n for n in r["nodes"] if n["key"] == silent.hex())
    t.equal({k: e[k] for k in e if k != "key"}, {"name": None, "addrs": [], "fingerprint": None, "expires": None, "offered": stamp(now - 30), "used": None, "problem": None, "problem_with": None, "asked": None}, "a package for a node that nobody knows")
    ask(one)
    ask(two, used=now - 1000, seen=now - 900)
    ask(three, problem="off")
    ask(four, used=now - 5, problem="unreached", when=now - 3)
    r = h.report()
    for c, offered, used, problem, when in ((one, now - 50, None, None, None), (two, now - 40, now - 1000, None, None), (three, None, None, "off", None), (four, None, now - 5, "unreached", now - 3)):
        e = entry(r, c)
        t.equal({k: e.get(k) for k in ("addrs", "fingerprint", "expires", "offered", "used", "problem", "problem_with")},
                {"addrs": [c.networks[0].split("/")[0]], "fingerprint": c.fingerprint.hex(), "expires": stamp(c.not_after), "offered": stamp(offered), "used": stamp(used), "problem": problem, "problem_with": stamp(when)}, f"entry of {c.name!r}")
        t.check(e.get("asked") in (stamp(asked[c.name] + d) for d in (-1, 0, 1)), f"asked of {c.name!r}: {e.get('asked')}")
    t.equal([sorted(e) for e in r["nodes"]], [sorted(["key", "name", "addrs", "fingerprint", "expires", "offered", "used", "problem", "problem_with", "asked"])] * 5, "fields of the entries")
    got = [(e["name"] or "", e["key"]) for e in r["nodes"] if "red" not in (e["name"] or "")]
    t.check(got == sorted(got), f"sorted by name, then by key: {got}")
    raw = h.n.ctl("bok-updates", "-json").out
    t.check("\x1b" not in raw and "\\u001b" not in raw.lower() and any("red" in (e["name"] or "") for e in r["nodes"]), "the escape sequence in a name does not appear")
    # Every number.
    for number in range(256):
        if number in NUMBERS.values() or number in (7, 15, 21, 100, 255):
            peers["phone1.bok"].ask(question(problem=number, when=now - 7))
            t.equal(entry(h.report(), one)["problem"], updates.WORDS.get(number, f"code {number}"), f"problem {number}")
    ask(one, used=now - 50, seen=now - 50)
    e = entry(h.report(), one)
    t.equal((e["used"], e["offered"], e["problem"], e["problem_with"]), (stamp(now - 50), stamp(now - 50), None, None), "only the last question counts")
    ask(one, used=2**32 - 1, seen=2**32 - 1, when=2**32 - 1)
    t.equal(entry(h.report(), one)["used"], stamp(2**32 - 1), "the greatest time")
    # A new certificate for the same key in another tunnel.
    renewed = h.net.ca.issue("phone1.bok", one.public, networks=["10.20.30.7/24"], groups=["new"])
    h.net.keys[renewed.raw] = h.net.keys[one.raw]
    h.visit(renewed).ask(question())
    t.equal(entry(h.report(), one)["fingerprint"], renewed.fingerprint.hex(), "the certificate of the last question")
    # Text.
    h.put(b"hello", "bad.update")
    h.reload(1, "with a bad file")
    r, text = h.report(), h.n.ctl("bok-updates")
    lines = text.out.splitlines()
    t.equal((text.returncode, lines[0]), (0, f"packages: 3 in {h.dir}, questions since {r['since']}"), "the first line of the text form")
    for e in r["nodes"]:
        found = [x for x in lines[1:] if e["key"] in x or any(a in x.split() for a in e["addrs"])]
        t.check(len(found) == 1, f"one line for {e['name']!r}: {len(found)}")
        if found and re.fullmatch(r"[\w.]+", e["name"] or ""):
            pairs = [("until", e["expires"]), ("offered", e["offered"]), ("used", e["used"]), ("asked", e["asked"]), ("problem", e["problem"]), ("with", e["problem_with"])]
            t.equal(found[0], "  ".join([e["name"], *e["addrs"], *(f"{k} {v}" for k, v in pairs if v)]), f"the line of {e['name']}")
    t.check('file "bad.update"  problem damaged' in lines, "the bad file appears in the text")
    t.check("\x1b" not in text.out, "no escape sequence in the text")
    # The memory ends with the process.
    h.n.stop()
    h.start()
    r = h.report()
    t.equal([e["asked"] for e in r["nodes"]], [None] * 3, "after a new start nobody has asked")


@test(secs=6)
def no_lighthouse(t):
    """bok ctl bok-updates on an ordinary node: since is null and both lists are empty. It answers no question"""
    net = Net(t, "LA")
    os.makedirs("/run/updates-A")
    net.lab.A.config["bok_updates"] = {"directory": "/run/updates-A", "fetch": True}
    net.lab.L.config["bok_updates"] = {"directory": "/run/updates-A"}
    phone = net.issue("phone1.bok", 7)
    with open("/run/updates-A/a.update", "wb") as f:
        f.write(package(CA, phone.public, [bytes(32)], "x", cert=phone))
    net.lab.start()
    r = net.lab.A.ctl("bok-updates", "-json")
    t.need(r.returncode == 0, f"bok ctl bok-updates: {r.out}{r.err}")
    r = json.loads(r.out)
    t.equal((r["since"], r["nodes"], r["files"]), (None, [], []), "the report")
    t.equal(net.lab.A.ctl("bok-updates").out, "updates: this node is no lighthouse\n", "as text")
    t.check(net.lab.A.grep("level=WARN.*bok_updates.directory is ignored, this node is no lighthouse"), "a warning in the log")
    p = net.peer(phone)
    tunnel = p.connect(net.lab.A)
    t.need(tunnel, "a tunnel to the node")
    t.equal(p.exchange(tunnel, question(), 1.5), None, "no answer to a question")
    t.check(net.lab.connected(net.lab.A, net.lab.L), "the node works as before")
    r = json.loads(net.lab.L.ctl("bok-updates", "-json").out)
    t.equal([n["asked"] for n in r["nodes"]], [None], "the program never asks a lighthouse, also with fetch: true")


@test(secs=30, cost=3)
def many_nodes(t):
    """200 phones ask at the same time, each gets its own package, and the report shows all of them"""
    h = Post(t)
    phones = [h.net.issue(f"p{i:03}.bok", [f"10.20.{30 + i // 200}.{i % 200 + 20}/16"]) for i in range(200)]
    raws = {c.raw: h.put(h.package(c, size=1000 + 7 * i)) for i, c in enumerate(phones)}
    # Their addresses do not lie in the network of the lighthouse, which has no route to them and does not need one.
    h.net.certify(h.n, "lighthouse.bok", ["10.20.30.10/16"])
    h.start()
    wrong, lock = [], threading.Lock()

    def work(mine):
        for c in mine:
            p = h.net.peer(c)
            tunnel = p.connect(h.n, seconds=15)
            result = updates.fetch(lambda m: p.exchange(tunnel, m, 5)) if tunnel else ("no tunnel", None)
            with lock:
                if result[:2] != ("done", raws[c.raw]):
                    wrong.append((c.name, result[0]))
            p.close()
    workers = [threading.Thread(target=work, args=(phones[i::10],)) for i in range(10)]
    [w.start() for w in workers]
    [w.join() for w in workers]
    t.equal(wrong[:5], [], f"phones that did not get their package ({len(wrong)})")
    r = h.report()
    t.equal(([n["name"] for n in r["nodes"]], sum(n["asked"] is not None for n in r["nodes"])), ([c.name for c in phones], 200), "the report")


# --- settings, section 17.6 ---

SETTINGS_ERRORS = [("empty", "bok_updates:\n", ": must be a mapping", 0), ("a number", "bok_updates: 5\n", ": must be a mapping", 0), ("a list", "bok_updates: [a]\n", ": must be a mapping", 0),
                   ("an unknown option", "bok_updates:\n  zone: x\n", ".zone: unknown option", 1), ("the first unknown one by alphabet", "bok_updates:\n  fetch: 5\n  zz: 1\n  aa: 1\n", ".aa: unknown option", 3),
                   *[(f"fetch {v}", f"bok_updates:\n  fetch: {v}\n", ".fetch: must be true or false", 1) for v in ("5", "yes", '"true"', "[true]", "", "{a: 1}")],
                   *[(f"directory {v}", f"bok_updates:\n  directory: {v}\n", ".directory: must be an absolute path", 1) for v in ("updates", "./updates", '""', "5", "true", "[/etc]", "{a: /etc}", "~")],
                   ("both are wrong", "bok_updates:\n  directory: x\n  fetch: 5\n", ".fetch: must be true or false|.directory: must be an absolute path", None)]
IGNORED = "bok_updates.fetch is ignored, only the library fetches updates"
IN_LIBRARY = "bok_updates.directory is ignored in the library"
ORDINARY = "bok_updates.directory is ignored, this node is no lighthouse"


@test(secs=6, namespace=False)
def settings_program(t):
    """Every error of the section bok_updates with its line, and the warnings of the program"""
    c = Checker(t)
    for what, text, error, line in SETTINGS_ERRORS:
        c.section(KEYED + text)
        r = c.run()
        place = r"\d+" if line is None else str(BOK_LINE + 2 + line)
        want = "|".join(rf"bok: {re.escape(c.path)}:{place}: bok_updates{re.escape(x)}\n" for x in error.split("|."))
        t.check(r.returncode == 1 and re.fullmatch(want.replace("bok_updatesdirectory", r"bok_updates\.directory"), r.err), f"{what}: expected {error!r} in line {place}, got {r.returncode} and {r.err!r}")
    folder = t.path("updates")
    os.mkdir(folder)
    lighthouse = "lighthouse:\n  am_lighthouse: true\n"
    for what, text, want in (("fetch: true", "bok_updates: {fetch: true}\n", [IGNORED]), ("fetch: false", "bok_updates: {fetch: false}\n", None), ("empty mapping", "bok_updates: {}\n", []), ("a directory on an ordinary node", f"bok_updates: {{directory: {folder}}}\n", [ORDINARY]),
                             ("both", f"bok_updates:\n  fetch: true\n  directory: {folder}\n", [IGNORED, ORDINARY]), ("no section", "", [])):
        c.section(KEYED + text)
        r = c.valid(what)
        got = re.findall(r'level=WARN msg="?(bok_updates[^"]*)"?', r.out)
        if want is not None:
            t.equal(sorted(got), sorted(want), f"{what}: warnings")
    head = "\n".join(x for x in c.head.splitlines() if x) + "\n"
    if "lighthouse:" not in head:
        c.section(KEYED + f"bok_updates: {{directory: {folder}}}\n" + lighthouse)
        r = c.run()
        t.equal((r.returncode, re.findall(r'level=WARN msg="?(bok_updates[^"]*)"?', r.out)), (0, []), f"on a lighthouse there is no warning: {r.err!r}")
    # The order of the sections, and a section in another file.
    c.section(KEYED + "  x: 1\nbok_updates: 5\n")
    c.invalid("an error in the section bok comes first", "FILE:LINE: bok.x: unknown option")
    c.section(KEYED + "Bok_updates: 5\nbok-updates: 5\n")
    c.valid("other names of sections are ignored")


@test(secs=3)
def settings_library(t):
    """The same errors from bok_check, with the code config, and the warnings of the library"""
    host = Host(t)
    key, pki = t.add_key(wire.Key()).text, json.dumps(pki_texts(t, "node-alpha"))
    head = yaml_head(base_config())
    first = head.count("\n") + 1
    for what, text, error, line in SETTINGS_ERRORS:
        r = host.check(head + text, key, pki)
        texts = [f"bok_updates{x}" for x in error.replace("|.", "|#.").split("|#")]
        place = r"\d+" if line is None else str(first + line)
        t.check(r.get("code") == "config" and any(re.fullmatch(rf"config:{place}: {re.escape(x)}", r.get("error", "")) for x in texts), f"{what}: {error!r}, line {place}, got {str(r)[:200]}")
    for what, text, want in (("fetch: true", "bok_updates: {fetch: true}\n", []), ("fetch: false", "bok_updates: {fetch: false}\n", []), ("directory", "bok_updates: {directory: /etc/bok/updates}\n", [IN_LIBRARY]), ("no section", "", [])):
        r = host.check(head + text, key, pki)
        t.need("error" not in r, f"{what} is valid: {str(r)[:200]}")
        t.equal([w for w in r["warnings"] if "bok_updates" in w], want, f"{what}: warnings")


@test(secs=3, namespace=False)
def invite_settings(t):
    """bok invite -settings does not write the section, from a node with it and from a lighthouse with it"""
    t.write("ca.crt", CA.cert.pem)
    config = {**base_config(), "bok_updates": {"directory": "/etc/bok/updates"}, "bok": {"key_file": t.write("keys", t.add_key(wire.Key()).text + "\n")}}
    for what, section in (("directory", {"directory": "/etc/bok/updates"}), ("fetch", {"fetch": True})):
        config["bok_updates"] = section
        t.write("config.yml", yaml_head(config))
        r = t.run(t.bok, "invite", "-settings", "-config", t.path("config.yml"))
        t.check(r.returncode == 0 and "bok_updates" not in r.out and "static_host_map" in r.out, f"{what}: {r.returncode}, {r.err!r}")


# --- the suite's own lighthouse ---

@test(secs=30, cost=2)
def own_lighthouse(t):
    """The checks of the answers with the suite's own lighthouse, and with mistakes in it that they must find"""
    t.bok = MODEL
    os.environ["BOK_REAL"] = f"{t.root}/build/bin/bok"
    h = Post(t)
    phone = h.phone()
    data = h.put(h.package(phone, size=3000))

    def attempt(fault):
        os.environ["BOK_MODEL_FAULTS"] = fault
        h.start()
        p, j = h.visit(phone), Judge(t)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(Abort):
            judge_answers(j, lambda m: h.ask(p, m), data)
        p.close()
        h.n.stop()
        return j.failures
    t.equal(attempt("")[:5], [], "without a mistake")
    for fault in ("too long", "ignores seen"):
        t.check(attempt(fault), f"the checks find the mistake {fault!r}")
    del os.environ["BOK_MODEL_FAULTS"]

