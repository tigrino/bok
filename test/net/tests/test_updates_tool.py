"""bok update (DESIGN 17.2 to 17.5): the computer that signs. lib/updates.py opens and calculates everything a second time,
lib/model_update.py is the suite's own program, with which updates.own_tool shows that the checks find mistakes."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import threading
import time

import enroll
import names
import size
import updates
import wire
from enroll import Authority, content, ed25519_verify, x25519
from harness import Abort, find_secrets, forms, test
from library import base_config
from names import DAY
from updates import Package, Pattern, content_hash, judge, package
from test_names_node import Judge

LIB = os.path.dirname(os.path.abspath(updates.__file__))
MODEL = f"{LIB}/model_update.py"
YEAR = 365 * DAY
MINUTE = r"\d{4}-\d\d-\d\d \d\d:\d\d UTC"
FETCH = {"bok_updates": {"fetch": True}}


def minute(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


class Office:
    """The computer with the CA key: ca.crt, ca.key, keys, phone.yml, nodes/ with records, updates/ with packages.
    environment is added to that of the program."""

    def __init__(self, t, name="office", ca=None, environment=None):
        self.t, self.dir, self.now = t, t.path(name), int(time.time())
        self.environment = environment or getattr(t, "environment", {})
        for d in ("nodes", "updates"):
            os.makedirs(f"{self.dir}/{d}")
        self.ca = ca or Authority("example-net", start=self.now - 3 * YEAR, end=self.now + 3 * YEAR)
        t.add_pem("CA key", self.ca.key_pem)
        self.key, self.private = t.add_key(wire.Key()), os.urandom(32)
        t.secrets.update(forms("node key", self.private))
        self.config = {**base_config(), **FETCH}
        self.write("ca.crt", self.ca.cert.pem)
        self.write("ca.key", self.ca.key_pem, 0o600)
        self.write("keys", self.key.text + "\n", 0o600)
        self.template()

    def write(self, name, text, mode=0o644):
        path = f"{self.dir}/{name}"
        with open(path, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        os.chmod(path, mode)
        return path

    def read(self, name):
        with open(f"{self.dir}/{name}", "rb") as f:
            return f.read()

    def exists(self, name):
        return os.path.lexists(f"{self.dir}/{name}")

    def template(self, text=None, **changes):
        """The settings of the phone. The comment shows that the text stays as it is."""
        self.settings = f"# for all phones, gr\u00fc\u00dfe\n{json.dumps({**self.config, **changes}, indent=1)}\n" if text is None else text
        self.write("phone.yml", self.settings)

    def issue(self, days=(-10, 355), groups=("phones",), ca=None, name="phone1.bok", networks=("10.20.30.7/24",), node=None, **options):
        """A certificate of the phone. days are relative to now, and can be exact with fractions."""
        start, end = (self.now + round(d * DAY) for d in days)
        return (ca or self.ca).issue(name, x25519(node or self.private), start, end, networks, groups, **options)

    def record(self, *certs, name="nodes/phone1.crt"):
        self.write(name, "".join(c.pem for c in certs))
        return certs

    def certs(self, name="nodes/phone1.crt"):
        """The certificates in a record."""
        return [enroll.parse_cert(2 if label.endswith("V2") else 1, raw) for label, raw in enroll.from_pem(self.read(name).decode())]

    def files(self):
        """Path -> content of everything except what is read only."""
        out = {}
        for d, _, found in os.walk(self.dir):
            for f in found:
                p = os.path.relpath(f"{d}/{f}", self.dir)
                if stat.S_ISREG(os.lstat(f"{self.dir}/{p}").st_mode):
                    out[p] = self.read(p)
        return out

    def command(self, *flags, cert="nodes/phone1.crt", groups="phones", template="phone.yml", out="updates/phone1.update"):
        """The command line. None leaves out a flag."""
        given = {"cert": cert, "groups": groups, "template": template, "out": out}
        return ["update", *(x for k, v in given.items() if v is not None for x in (f"-{k}", v)), *flags]

    def run(self, *flags, offset=None, binary=None, env=None, prefix=(), **options):
        """One call, without a terminal. offset is a wrong clock in seconds."""
        if offset is not None:
            name = f"offset-{threading.get_ident()}"
            self.t.write(name, str(offset))
            prefix = [*prefix, sys.executable, "-B", f"{LIB}/clock.py", self.t.path(name), self.t.path(name + ".pid")]
        program = binary or self.t.bok
        # clock.py changes the first program that it starts, which must not be the one that looks for Python.
        return self.t.run(*prefix, *([sys.executable, "-B"] if program.endswith(".py") else []), program, *self.command(*flags, **options), cwd=self.dir, input=b"", start_new_session=True,
                          env={**{k: v for k, v in os.environ.items() if k != "NEBULA_CA_PASSPHRASE"}, **self.environment, **(env or {})})

    def open(self, name="updates/phone1.update", cas=None):
        """The content of a package as the phone sees it, checked completely up to the certificate in use."""
        p = Package(self.read(name))
        p.verify(cas or [self.ca.cert])
        o = p.open(self.private)
        o.package, o.header_time = p, p.created
        return o


def refused(o, what, code, text, *flags, out_=r"", **options):
    """A call that fails: exit code, text, nothing on stdout except out_, and no file changed."""
    t, before = o.t, o.files()
    r = o.run(*flags, **options)
    t.check(r.returncode == code and re.search(f"(?m)^bok: {text}", r.err), f"{what}: expected code {code} and {text!r}, got {r.returncode} and {r.err.strip()[-300:]!r}")
    t.check(re.fullmatch(out_, r.out), f"{what}: stdout: {r.out!r}")
    after = o.files()
    t.equal(sorted(k for k in {*before, *after} if before.get(k) != after.get(k)), [], f"{what}: changed files")
    return r


def warned(r):
    """The texts of the warnings. Nothing else may be on stderr of a call that did not fail."""
    lines = r.err.splitlines()
    return [x.removeprefix("Warning: ") if x.startswith("Warning: ") else f"NO WARNING: {x}" for x in lines]


def ends_with_ca(ca):
    return f"the certificate ends with the CA {json.dumps(ca.cert.name)} on {minute(ca.cert.not_after)}, before the validity that was asked for"


def written(o, what, r, new, before=(), *, groups=("phones",), keys=None, cas=None, end=None, lasts=YEAR, warnings=(), after=None, offset=0, record="nodes/phone1.crt", out="updates/phone1.update"):
    """Everything about a call that wrote a package. new says whether there is a new certificate, before are those of the
    record before, after is the time of the last package. The new one ends at end or lasts so many seconds. Returns the opened package."""
    t, now = o.t, time.time() + offset
    t.equal(r.returncode, 0, f"{what}: exit code, {r.err.strip()[-300:]!r}")
    if r.returncode:
        raise Abort(f"{what}: no package")
    x, certs = o.open(out, cas), o.certs(record)
    t.equal([c.raw for c in certs[int(new):]], [c.raw for c in before], f"{what}: the earlier certificates stay in the record")
    c = certs[0]
    t.equal(x.cert.raw, c.raw, f"{what}: the package has the first certificate of the record")
    if new:
        first = before[0]
        t.equal((c.version, c.name, c.networks, c.unsafe, c.public, c.curve, c.is_ca), (first.version, first.name, first.networks, first.unsafe, first.public, 0, False), f"{what}: the new certificate is for the same node")
        t.equal(sorted(c.groups), sorted(groups), f"{what}: its groups")
        signer = (cas or [o.ca.cert])[0]
        t.check(abs(c.not_before - max(now - 300, signer.not_before)) < 15, f"{what}: it begins 5 minutes ago: {c.not_before - now:.0f} s")
        t.check(abs(c.not_after - (end or min(now + lasts, signer.not_after))) < 15, f"{what}: its end: {minute(c.not_after)}, expected {minute(end or min(now + lasts, signer.not_after))}")
    t.equal([a.raw for a in x.cas], [a.raw for a in cas or [o.ca.cert]], f"{what}: CAs of the package")
    t.equal(x.keys, [k.secret for k in keys or [o.key]], f"{what}: network keys")
    t.equal(x.config, o.settings, f"{what}: the settings are unchanged")
    want = max(now, (after or 0) + 1)
    t.check(-15 < x.created - want < 15 and x.created > (after or 0), f"{what}: time of creation: {x.created - want:.0f} s from the expected one")
    # Files.
    raw, plain = o.read(out), x.package.plaintext(o.private)
    for name, mode in ((record, 0o644), (out, 0o644), (out + ".state", 0o600)):
        t.check(o.exists(name) and (name == record and not new or stat.S_IMODE(os.stat(f"{o.dir}/{name}").st_mode) == mode), f"{what}: mode of {name}")
    # An earlier call that was ended may have left one for the record, which is not written now.
    t.equal([f for f in o.files() if f.endswith(".tmp") and (new or not f.startswith(record))], [], f"{what}: temporary files")
    state = o.read(out + ".state").decode() if o.exists(out + ".state") else ""
    t.check(state.startswith("bokupdate1 ") and state.count("\n") == 1 and state.endswith("\n") and content_hash(plain, x.created) in state.split(), f"{what}: one line with the hash of the content in the state: {state!r}")
    t.equal(find_secrets(t.secrets, state.encode()), [], f"{what}: secrets in the state")
    # Output.
    word = "Certificate:" if new else "Present certificate:"
    pattern = f"{word} +{re.escape(record)}, fingerprint {c.fingerprint.hex()}, valid until {minute(c.not_after)}\n(Removed: .*\n)*Package: +{re.escape(out)}, {len(raw)} bytes, created {minute(x.created)}\n"
    t.check(re.fullmatch(pattern, r.out), f"{what}: stdout: {r.out!r}")
    t.equal(sorted(warned(r)), sorted(warnings), f"{what}: warnings")
    return x


def nothing(o, what, r, before, warnings=(), out="updates/phone1.update", record="nodes/phone1.crt"):
    """Exit code 3: one line, and nothing was written. before are the files before the call."""
    t = o.t
    t.equal((r.returncode, r.out), (3, f"Nothing to do: {out}, certificate valid until {minute(o.certs(record)[0].not_after)}\n"), f"{what}: exit code and stdout, {r.err.strip()[-300:]!r}")
    t.equal(sorted(warned(r)), sorted(warnings), f"{what}: warnings")
    t.equal(o.files() == before, True, f"{what}: nothing was written")


# --- the suite's own implementation ---

@test(secs=8, namespace=False)
def own_checks(t):
    """The suite's own packages: the vectors, every changed byte and shorter length is refused, the questions and answers for all lengths"""
    v = Pattern()
    with open(f"{t.root}/doc/DESIGN.md") as f:
        design = re.sub(r"\s+", "", f.read())
    t.check(v.cert.raw.hex() in design and v.ca.cert.raw.hex() in design, "certificate and CA stand in section 13.10")
    t.check(v.other.cert.raw.hex() in design, "the second CA stands in section 17.2")
    for two in (False, True):
        parts = v.make(two)
        raw, what = parts["package"], "second package" if two else "first package"
        for name in ("package", "content in the state file"):
            t.check(parts[name].hex() in design, f"{what}: {name} is that of section 17.2")
        t.equal((raw[:76], raw[-64:]), (parts["header"], parts["signature"]), "its parts")
        t.equal(judge(raw, v.node, v.cert, [v.ca.cert], now=v.created)[0], "new", "it is accepted")
    raw, wrong = v.make()["package"], []
    for i in range(len(raw)):
        if i % 7 and 90 < i < len(raw) - 70:
            continue    # each check costs milliseconds
        for bit in (1, 128):
            changed = raw[:i] + bytes([raw[i] ^ bit]) + raw[i + 1:]
            if judge(changed, v.node, v.cert, [v.ca.cert], now=v.created)[0] == "new":
                wrong.append(i)
    t.equal(wrong, [], "changed bytes that were accepted")
    t.equal([n for n in (*range(0, 200), *range(200, len(raw), 13), len(raw) + 1) if judge((raw + b"\0")[:n], v.node, v.cert, [v.ca.cert], now=v.created)[0] == "new"], [], "other lengths that were accepted")
    # Each reason, with the word of section 17.3.
    stranger = Authority("other-net")
    for what, change, want in damaged_packages(v.ca, stranger, v.node, v.cert, [v.network], v.created):
        got = judge(change, v.node, v.cert, [v.ca.cert])[0]
        # Of step 10 the suite knows only the validity.
        t.check(got == want or got == "new" and (want == "settings" or "block list" in what), f"{what}: expected {want}, got {got}")
    # Messages.
    data = os.urandom(3000)
    head = b"bokupd1\n" + bytes(32) + (1000).to_bytes(4, "big")
    data = head + data[len(head):]
    for n in range(0, 1300):
        for q in (updates.question(size=n), updates.question(size=n, offset=2000, digest=hashlib.sha256(data).digest())):
            out = updates.answer(data, q)
            t.check((out is None) == (n < updates.FIELDS) and len(out or b"") <= max(n, 0), f"a question with {n} bytes") if n in (62, 63) or out and len(out) > n else None
    for largest in (1100, 460, 700):
        result, got, count = updates.fetch(lambda q: updates.answer(data, q), size=updates.draw(largest))
        t.check(result == "done" and got == data and count >= 3000 // largest, f"a transfer with at most {largest} bytes: {result}, {count} questions")
    t.equal([updates.fetch(lambda q: updates.answer(d, q), seen=s)[0] for d, s in ((None, 0), (data, 1000), (data, 1001), (data, 999))], ["nothing", "nothing", "nothing", "done"], "seen")
    t.equal((updates.question_range(1100, True), updates.question_range(1100, False), updates.question_range(460, False)), ((126, 350), (600, 1100), (230, 460)), "limits of the lengths")


def damaged_packages(ca, stranger, node, present, keys, created):
    """What, package, and the word for it. present is the certificate in use, ca its CA, which the phone has."""
    public = x25519(node)
    good = {"cert": present, "created": created}
    config = json.dumps({**base_config(), **FETCH})

    def make(**changes):
        o = {**good, **changes}
        return package(o.pop("by", ca), o.pop("node", public), o.pop("keys", keys), o.pop("config", config), **o)
    base = make()
    plain = content(public, [ca.cert], present, keys, config, created)
    issue = ca.issue
    span = (present.not_before, present.not_after, present.networks, present.groups)
    other = os.urandom(32)
    # Steps 1 and 2.
    yield from (("too short", base[:187], "damaged"), ("too long", updates.resign(ca, base[:-64] + bytes(65537 - len(base)) + bytes(64)), "damaged"), ("another version", updates.resign(ca, b"bokupd2\n" + base[8:]), "damaged"),
                ("for another node", make(node=x25519(other), cert=issue("phone1.bok", x25519(other), *span)), "damaged"))
    # Step 3.
    yield from (("older than the certificate in use", make(created=present.not_before - 1), "ignored"), ("25 hours ahead", make(created=int(time.time()) + 25 * 3600), "ignored"))
    # Steps 4 and 5.
    yield from (("of a foreign CA", make(by=stranger, cas=[stranger.cert], cert=stranger.issue(present.name, public, networks=present.networks)), "other_ca"), ("foreign CA in the header", make(signer=stranger.cert.fingerprint), "other_ca"),
                ("signed by somebody else", make(seed=stranger.seed), "damaged"), ("signature without a context", make(context=None), "damaged"), ("signature of a reply", make(context=b"bok enroll reply 1"), "damaged"),
                ("signature of an invitation", make(context=b"bok invite 1"), "damaged"), ("a changed byte of the content", base[:200] + bytes([base[200] ^ 1]) + base[201:], "damaged"))
    # Step 6: everything here is signed.
    yield from (("encrypted for another key", make(receiver=x25519(other)), "content"), ("another text for HPKE", make(info=b"bok enroll reply 1" + base[:76]), "content"),
                ("the content under another header", updates.resign(ca, base[:40] + (created + 1).to_bytes(4, "big") + base[44:]), "content"), ("key of low order", updates.resign(ca, base[:76] + bytes(32) + base[108:]), "content"))
    # Step 7.
    yield from (("empty content", make(plain=b""), "content"), ("cut off", make(plain=plain[:300]), "content"), ("another node key inside", make(inner_node=x25519(other)), "content"), ("another time inside", make(inner_created=created - 1), "content"),
                ("no CA", make(plain=content(public, [], present, keys, config, created)), "content"), ("five CAs", make(cas=[ca.cert, *(Authority(f"ca{i}").cert for i in range(4))]), "content"), ("the CA twice", make(cas=[ca.cert, ca.cert]), "content"),
                ("a CA that is none", make(cas=[ca.cert, present]), "content"), ("without the signer", make(cas=[stranger.cert]), "content"), ("certificate of another CA in it", make(cas=[ca.cert, stranger.cert], cert=stranger.issue(present.name, public, networks=present.networks)), "content"),
                ("no network key", make(keys=[]), "content"), ("five network keys", make(keys=[bytes([i]) * 32 for i in range(5)]), "content"), ("a network key twice", make(keys=[keys[0], keys[0]]), "content"), ("settings with NUL", make(config=config + "\0"), "content"), ("settings that are no UTF-8", make(config=config.encode() + b"\xff"), "content"))
    # Steps 8 and 9.
    yield from (("a certificate of a CA", make(cert=issue(present.name, public, *span[:2], ca=True, issuer=ca.cert.fingerprint)), "certificate"), ("a wrong signature of the certificate", make(cert=issue(present.name, public, *span, signature=bytes(64))), "certificate"),
                ("certificate for another key", make(cert=issue(present.name, x25519(other), *span)), "certificate"), ("another name", make(cert=issue("phone2.bok", public, *span)), "certificate"),
                ("another address", make(cert=issue(present.name, public, *span[:2], ["10.20.30.8/24"], present.groups)), "certificate"), ("another prefix", make(cert=issue(present.name, public, *span[:2], [present.networks[0].replace("/24", "/25")], present.groups)), "certificate"),
                ("one more address", make(cert=issue(present.name, public, *span[:2], [*present.networks, "2001:db8:30::7/64"], present.groups)), "certificate"), ("an unsafe network", make(cert=issue(present.name, public, *span, unsafe=["192.0.2.0/24"])), "certificate"))
    # Step 10.
    now = int(time.time())
    blocked = json.dumps({**base_config(), **FETCH, "pki": {"blocklist": [present.fingerprint.hex()]}})
    # Empty settings are a correct package, but not for the library (17.2).
    yield from (("no settings", make(config=""), "settings"), ("an expired certificate", make(cert=issue(present.name, public, present.not_before, now - 60, present.networks, present.groups), created=now - 10), "certificate"),
                ("settings with a mistake", make(config="bok: {x: 1}\n"), "settings"), ("no YAML", make(config="a: ["), "settings"), ("with logging", make(config=json.dumps({**base_config(), **FETCH, "logging": {"level": "info"}})), "settings"),
                ("a certificate on its own block list", make(config=blocked), "certificate"))


# --- bok update: what it writes ---

def judge_written(t):
    """The first package, every reason for a new certificate and nothing to do. t.bok is the program."""
    o = Office(t, f"written-{random.randrange(1 << 40)}")
    first, = o.record(o.issue())
    x = written(o, "a present certificate", o.run(), False, [first])
    files = o.files()
    nothing(o, "once more", o.run(), files)
    r = o.run(groups="phones,family")
    y = written(o, "other groups", r, True, [first], groups=("phones", "family"), after=x.created)
    t.check(y.cert.fingerprint != first.fingerprint, "another certificate")
    files = o.files()
    nothing(o, "the groups in another order", o.run(groups="family,phones"), files)
    z = written(o, "without groups", o.run(groups=""), True, o_certs := [y.cert, first], groups=(), after=y.created)
    # The next one: old enough.
    old, = o.record(o.issue((-31, 334), ()))
    a = written(o, "older than 30 days", o.run(groups=""), True, [old], groups=(), after=z.created)
    young, = o.record(o.issue((-29, 336), ()))
    b = written(o, "29 days old", o.run(groups=""), False, [young], after=a.created)
    written(o, "with -renew-after 672h", o.run("-renew-after", "672h", groups=""), True, [young], groups=(), after=b.created)
    t.equal(len(o_certs), 2, "precondition")


@test(secs=4, namespace=False)
def tool_written(t):
    """bok update: record, package, state, modes and output, with a present and a new certificate, and nothing to do"""
    judge_written(t)


@test(secs=6, namespace=False)
def tool_usage(t):
    """bok update: every wrong call ends with 2 and its text, and nothing is written"""
    o = Office(t)
    o.record(o.issue())
    for name in ("cert", "groups", "template", "out"):
        refused(o, f"without -{name}", 2, f"-{name} is missing", **{name: None})
        if name != "groups":
            refused(o, f"-{name} with an empty value", 2, f"-{name} is missing" if name != "out" else "-out(:| is missing)", **{name: ""})
    refused(o, "an argument", 2, "update accepts no arguments", "phone1")
    refused(o, "an argument in front", 2, "", "-duration", "8760h", "x", "-renew-after", "1h")
    for out in ("updates/phone1", "updates/phone1.update.bak", "updates/phone1.Update", "updates/phone1.update/"):
        refused(o, f"-out {out}", 2, r"-out: the name must end in \.update", out=out)
    for value in ("0s", "-1h"):
        refused(o, f"-renew-after {value}", 2, "-renew-after: must be positive", "-renew-after", value)
    for flags in (("-duration", "720h"), ("-duration", "1h"), ("-duration", "0s"), ("-duration", "-1h"), ("-duration", "100h", "-renew-after", "100h"), ("-renew-after", "8760h")):
        refused(o, " ".join(flags), 2, "-duration: must be (longer than -renew-after|positive)", *flags)
    for flags in (("-x",), ("-duration", "soon"), ("-renew-after", "30"), ("-duration",)):
        refused(o, f"{flags}", 2, ".+", *flags)
    # The mistakes in the call come before every file is read.
    refused(o, "nothing exists", 2, "-out", cert="nowhere", template="nowhere", out="nowhere/x")
    r = o.run()
    t.equal(r.returncode, 0, f"and the correct call: {r.err}")


@test(secs=10, namespace=False)
def tool_errors(t):
    """bok update: every error of the procedure ends with 1 and its text, and nothing is written"""
    o = Office(t)
    good = o.issue()
    other = Authority("other-net", start=o.now - YEAR)
    t.add_pem("other CA key", other.key_pem)
    rec, p256 = r"nodes/phone1\.crt", o.ca.issue("phone1.bok", b"\4" + os.urandom(64), o.now - DAY, o.now + YEAR, ["10.20.30.7/24"], ["phones"], curve=1)

    def row(what, text, certs=(good,), flags=(), **options):
        o.record(*certs)
        refused(o, what, 1, text, *flags, **options)
    row("two nodes, another key", f"{rec}: the certificates belong to different nodes", (good, o.issue(node=os.urandom(32))))
    row("two nodes, another name", f"{rec}: the certificates belong to different nodes", (good, o.issue(name="phone2.bok")))
    row("two nodes, another address", f"{rec}: the certificates belong to different nodes", (good, o.issue(networks=["10.20.30.8/24"])))
    row("two nodes, unsafe networks", f"{rec}: the certificates belong to different nodes", (good, o.issue(unsafe=["192.0.2.0/24"])))
    row("the curve P256", f"{rec}: uses the curve P256, updates need Curve25519", (p256,))
    row("the certificate of a CA", f"{rec}: no certificate of a node", (o.ca.cert,))
    for what, text in (("empty", ""), ("text", "hello\n"), ("a private key", o.ca.key_pem), ("damaged", good.pem[:200])):
        o.write("nodes/phone1.crt", text)
        refused(o, f"record: {what}", 1, f"{rec}: ")
    o.write("nodes/phone1.crt", good.pem + "\n" * 65536)
    refused(o, "a large record", 1, f"{rec}: larger than 64 KiB")
    row("no record", r"nodes/nowhere\.crt: ", cert="nodes/nowhere.crt")
    row("an expired certificate", "certificate: expired, this node needs an invitation", (o.issue((-300, -0.01)),))
    row("another CA", r"certificate: was not issued by a CA in ca\.crt", (o.issue(ca=other),))
    row("a wrong signature", r"certificate: was not issued by a CA in ca\.crt", (o.issue(signature=bytes(64)),))
    o.template(pki={"blocklist": [good.fingerprint.hex()]})
    row("on the block list", "certificate: is on the block list of the template")
    row("on the block list, with other groups", "certificate: is on the block list of the template", groups="family")
    earlier = o.issue((-40, 300))
    o.template(pki={"blocklist": [earlier.fingerprint.hex()]})
    o.record(good, earlier)
    t.equal(o.run().returncode, 0, "an earlier certificate on the block list is no error")
    # The template.
    for what, changes, text in (("no permission", {"bok_updates": {}}, r"template: bok_updates\.fetch is missing, the node would never ask again\. Set it to true, or to false to end its updates"),
                                ("no section", {"bok_updates": None}, "template: "), ("logging", {"logging": {"level": "info"}}, "template: logging must not be set"), ("a wrong option", {"bok": {"x": 1}}, r"template: .*bok\.x: unknown option"),
                                ("a wrong permission", {"bok_updates": {"fetch": "yes"}}, r"template: .*bok_updates\.fetch: must be true or false"), ("pki.ca", {"pki": {"ca": "x"}}, r"template: pki\.ca must not be set"),
                                ("pki.key", {"pki": {"key": "x"}}, r"template: pki\.key must not be set")):
        o.template(**changes)
        row(f"template: {what}", text)
    o.config.pop("bok_updates")
    o.template()
    row("template: without the section", r"template: bok_updates\.fetch is missing")
    o.config.update(FETCH)
    o.template()
    o.template(o.settings + f"# {t.add_key(wire.Key()).text}\n")
    row("template: a key in a comment", "template: contains a secret")
    o.template("a: [")
    row("template: no YAML", "template: ")
    o.template()
    row("no template", r"nowhere\.yml: ", template="nowhere.yml")
    row("a large template", r"large\.yml: larger than 32 KiB", template=os.path.basename(o.write("large.yml", o.settings + "#\n" * 16384)))
    # CA and keys.
    o.write("foreign.key", other.key_pem, 0o600)
    row("the key of another CA", "CA key: does not belong to the first CA certificate", flags=("-ca-key", "foreign.key"))
    o.write("open.key", o.ca.key_pem, 0o604)
    row("a CA key for everybody", r"open\.key: ", flags=("-ca-key", "open.key"))
    o.write("open.keys", o.key.text + "\n", 0o604)
    row("network keys for everybody", r"open\.keys: ", flags=("-keys", "open.keys"))
    o.write("bad.keys", "hello\n", 0o600)
    row("no network key", r"bad\.keys", flags=("-keys", "bad.keys"))
    gone = Authority("example-net", start=o.now - YEAR, end=o.now - 60)
    o.write("gone.crt", gone.cert.pem)
    o.write("gone.key", gone.key_pem, 0o600)
    t.add_pem("CA key", gone.key_pem)
    row("an expired CA", "CA certificate: expired", (o.issue((-300, -0.001), ca=gone),), ("-ca-crt", "gone.crt", "-ca-key", "gone.key"))
    p = t.run(t.bok_cert, "ca", "-name", "p256-net", "-curve", "P256", "-out-crt", "p.crt", "-out-key", "p.key", cwd=o.dir)
    t.need(p.returncode == 0, p.err)
    t.add_pem("CA key", o.read("p.key").decode())
    row("a CA with P256", "CA certificate: uses the curve P256", flags=("-ca-crt", "p.crt", "-ca-key", "p.key"))
    many = [Authority(f"net{i}").cert.pem for i in range(4)]
    o.write("five.crt", o.ca.cert.pem + "".join(many))
    row("five CAs", ".*more than four certificates", flags=("-ca-crt", "five.crt"))
    row("a group that is empty", "groups: entry 2 is empty", groups="phones,")
    # Directories.
    row("no directory for the package", ".*nowhere", out="nowhere/phone1.update")
    row("no directory for the record", ".*nowhere", cert="nowhere/phone1.crt")
    os.mkdir(f"{o.dir}/updates/dir.update")
    # The line about the certificate comes before the package is written. The exit code decides.
    row("the package is a directory", ".+", out_="((Present c|C)ertificate: .*\n)?", out="updates/dir.update")
    # Too large: the greatest template and 100 more groups in a CA certificate are far from 64 KiB, four large CAs are not.
    huge = [(a := Authority(f"net{i}")).issue(f"net{i}", a.public, o.now - YEAR, o.now + YEAR, groups=[f"group-{j:04}-" + "x" * 40 for j in range(270)], ca=True) for i in range(3)]
    o.write("huge.crt", o.ca.cert.pem + "".join(c.pem for c in huge))
    if len(o.read("huge.crt")) <= 65536:
        o.template(o.settings + "# " + "x" * 30000 + "\n")
        row("too large", "the package is too large", flags=("-ca-crt", "huge.crt"))
        o.template()
    o.record(good)
    r = o.run()
    t.equal(r.returncode, 0, f"after all of this the correct call still works: {r.err}")


@test(secs=4, namespace=False)
def tool_warnings(t):
    """bok update: each warning, alone and together, on stderr"""
    o = Office(t)
    first, = o.record(o.issue())
    o.template(bok_updates={"fetch": False})
    text = "bok_updates.fetch is false, this is the last package that the node takes"
    x = written(o, "fetch: false", o.run(), False, [first], warnings=[text])
    o.template(sshd={"enabled": True}, listen={"host": "0.0.0.0", "port": 4242})
    r = o.run()
    t.check(r.returncode == 0 and len(warned(r)) == 2 and any("sshd" in w for w in warned(r)) and any("4242" in w for w in warned(r)), f"warnings about the template as in bok enroll: {r.err!r}")
    # Shorter than the present one, but not because of the CA.
    o.template()
    r = o.run("-duration", "2000h", groups="family")
    c = o.certs()[0]
    written(o, "a shorter validity", r, True, [first], groups=("family",), lasts=2000 * 3600, after=x.created,
            warnings=[f"the new certificate ends before the present one, on {minute(c.not_after)} instead of {minute(first.not_after)}"])
    # A large certificate, section 16.5.
    o.record(first)
    r = o.run(groups="g" * 1500)
    t.equal((r.returncode, warned(r)), (0, [size.warning(o.certs()[0])]), "a large certificate")
    # Without groups, although others have some: no warning, because the groups are always given.
    os.mkdir(f"{o.dir}/phones")
    o.write("phones/x.crt", o.issue(name="phone9.bok", node=os.urandom(32)).pem)
    o.record(first)
    t.equal(warned(o.run(groups="")), [], "a phone without groups")


@test(secs=6, namespace=False)
def tool_nothing(t):
    """bok update: what leads to a new package without a new certificate, and what does not. A missing or damaged state is no error"""
    o = Office(t)
    first, = o.record(o.issue())
    last = [written(o, "first", o.run(), False, [first]).created]
    second = t.add_key(wire.Key())
    third = Authority("third-net", start=o.now - YEAR)
    state, out = "updates/phone1.update.state", "updates/phone1.update"

    def again(what, change, *flags, keys=None, cas=None):
        change()
        x = written(o, what, o.run(*flags), False, [first], after=last[-1], keys=keys, cas=cas)
        last.append(x.created)
        files = o.files()
        nothing(o, f"{what}, then once more", o.run(*flags), files)
        return x
    again("another template", lambda: o.template(listen={"host": "0.0.0.0", "port": 0}, tun={"mtu": 1280}))
    again("only a comment of the template", lambda: o.template(o.settings + "# x\n"))
    again("a second network key", lambda: o.write("keys", f"{o.key.text}\n{second.text}\n", 0o600), keys=[o.key, second])
    again("network keys in another order", lambda: o.write("keys", f"{second.text}\n{o.key.text}\n", 0o600), keys=[second, o.key])
    files = o.files()
    o.write("keys", f"# a comment\n\n {second.text} \n{o.key.text}\n", 0o600)
    files = o.files()
    nothing(o, "a comment in the key file", o.run(), files)
    again("one more CA", lambda: o.write("ca.crt", o.ca.cert.pem + third.cert.pem), keys=[second, o.key], cas=[o.ca.cert, third.cert])
    good, keep, options = o.read(state), o.read(out), {"keys": [second, o.key], "cas": [o.ca.cert, third.cert]}
    for what, change in (("no state", lambda: os.unlink(f"{o.dir}/{state}")), ("an empty state", lambda: o.write(state, "")), ("a damaged state", lambda: o.write(state, "bokupdate1 x y\n")), ("another version of the state", lambda: o.write(state, b"bokupdate2" + good[10:])),
                         ("binary data as state", lambda: o.write(state, os.urandom(200))), ("a large state", lambda: o.write(state, "x" * 100000)), ("no package", lambda: os.unlink(f"{o.dir}/{out}")), ("a damaged package", lambda: o.write(out, "hello")),
                         ("a package that was cut", lambda: o.write(out, o.read(out)[:300]))):
        again(what, change, **options)
    # An older package under the name of the present one, for example from a backup.
    again("an older package came back", lambda: o.write(out, keep), **options)
    t.equal(sorted(last), last, "the times only grow")
    t.equal(len(set(last)), len(last), "and are all different")


@test(secs=6, namespace=False)
def tool_certificate(t):
    """bok update: when a certificate is replaced, its end, the last year of a CA, versions, and what stays in the record"""
    o = Office(t)
    # -duration, and the CA as its limit, which is no error.
    first, = o.record(o.issue((-31, 100)))
    x = written(o, "-duration 1000h", o.run("-duration", "1000h"), True, [first], lasts=1000 * 3600, warnings=[f"the new certificate ends before the present one, on {minute(o.now + 1000 * 3600)} instead of {minute(first.not_after)}"])
    written(o, "-duration beyond the CA", o.run("-duration", "40000h", groups="a"), True, [x.cert, first], groups=("a",), end=o.ca.cert.not_after, after=x.created, warnings=[ends_with_ca(o.ca)])
    # The last year of a CA.
    late = Office(t, "late", Authority("late-net", start=o.now - 9 * YEAR, end=o.now + 100 * DAY))
    late.now = o.now    # to the second, because the certificates end with the CA
    for flags in ((), ("-duration", "8760h"), ("-duration", "20000h")):
        c, = late.record(late.issue((-90, 100)))
        shutil.rmtree(f"{late.dir}/updates")
        os.mkdir(f"{late.dir}/updates")
        y = written(late, f"last year, {flags}, old but ends with the CA", late.run(*flags), False, [c], warnings=[ends_with_ca(late.ca)])
        files = late.files()
        nothing(late, f"last year, {flags}, once more", late.run(*flags), files, [ends_with_ca(late.ca)])
        written(late, f"last year, {flags}, other groups", late.run(*flags, groups="family"), True, [c], groups=("family",), end=late.ca.cert.not_after, after=y.created, warnings=[ends_with_ca(late.ca)])
    c, = late.record(late.issue((-90, 50)))
    z = written(late, "last year, old and ends before the CA", late.run(), True, [c], end=late.ca.cert.not_after, after=y.created + 1, warnings=[ends_with_ca(late.ca)])
    c, = late.record(late.issue((-90, 100)))
    written(late, "last year, a shorter one was asked for", late.run("-duration", "1000h"), True, [c], lasts=1000 * 3600, after=z.created, warnings=[f"the new certificate ends before the present one, on {minute(o.now + 1000 * 3600)} instead of {minute(c.not_after)}"])
    # What stays in the record: expired ones for one year.
    keep = [o.issue((-40, 300)), o.issue((-300, -1)), o.issue((-800, -364.9))]
    gone = [o.issue((-900, -365.1)), o.issue((-1000, -500))]
    o.record(*keep, *gone)
    r = o.run()
    t.equal(r.returncode, 0, f"a long record: {r.err}")
    t.equal([c.raw for c in o.certs()[1:]], [c.raw for c in keep], "expired ones stay for one year after their end, in the same order")
    lines = [x for x in r.out.splitlines() if x.startswith("Removed:")]
    t.equal([re.sub(r"Removed: +", "", x).split()[0] for x in lines], [c.fingerprint.hex() for c in gone], "each removed certificate is printed")
    t.equal([x.split(":")[0] for x in r.out.splitlines()], ["Certificate", "Removed", "Removed", "Package"], "order of the lines")
    # Version 1.
    v1 = names.issue_v1(o.ca, "phone1.bok", x25519(o.private), o.now - 10 * DAY, o.now + 200 * DAY, ["10.20.30.7/24"], ["phones"])
    o.record(v1)
    os.unlink(f"{o.dir}/updates/phone1.update")
    r = o.run()
    t.check(r.returncode in (0, 1), f"a certificate of version 1 from a CA of version 2: {r.returncode}, {r.err!r}")
    ca = t.run(t.bok_cert, "ca", "-name", "first-net", "-version", "1", "-duration", "20000h", "-out-crt", "ca1.crt", "-out-key", "ca1.key", cwd=o.dir)
    t.need(ca.returncode == 0, ca.err)
    one = Office(t, "one", Authority.load(f"{o.dir}/ca1.crt", f"{o.dir}/ca1.key"))
    old = names.issue_v1(one.ca, "phone1.bok", x25519(one.private), one.ca.cert.not_before, o.now + 200 * DAY, ["10.20.30.7/24"], ["phones"])
    one.record(old)
    a = written(one, "version 1, present", one.run(), False, [old])
    written(one, "version 1, new", one.run(groups="a,b"), True, [old], groups=("a", "b"), after=a.created)
    # Names that are not simple, several addresses, unsafe networks.
    special = o.issue(name="Gr\u00f6\u00dfe / 7", networks=["10.20.30.7/24", "2001:db8:30::7/64"], unsafe=["192.0.2.0/24"])
    o.record(special, name="nodes/special.crt")
    written(o, "several networks", o.run(cert="nodes/special.crt", out="updates/special.update", groups="x"), True, [special], groups=("x",), record="nodes/special.crt", out="updates/special.update")


@test(secs=4, namespace=False)
def tool_new_ca(t):
    """bok update: the three steps of a change of the CA for one phone (17.12)"""
    o = Office(t)
    new = Authority("new-net", start=o.now - DAY, end=o.now + 9 * YEAR)
    t.add_pem("new CA key", new.key_pem)
    o.write("both.crt", o.ca.cert.pem + new.cert.pem)
    o.write("turned.crt", new.cert.pem + o.ca.cert.pem)
    o.write("new.crt", new.cert.pem)
    o.write("new.key", new.key_pem, 0o600)
    first, = o.record(o.issue())
    a = written(o, "step 1", o.run("-ca-crt", "both.crt"), False, [first], cas=[o.ca.cert, new.cert])
    refused(o, "step 3 instead of step 2", 1, r"certificate: was not issued by a CA in new\.crt", "-ca-crt", "new.crt", "-ca-key", "new.key")
    b = written(o, "step 2", o.run("-ca-crt", "turned.crt", "-ca-key", "new.key"), True, [first], cas=[new.cert, o.ca.cert], after=a.created)
    c = written(o, "step 3", o.run("-ca-crt", "new.crt", "-ca-key", "new.key"), False, [b.cert, first], cas=[new.cert], after=b.created)
    files = o.files()
    nothing(o, "step 3 again", o.run("-ca-crt", "new.crt", "-ca-key", "new.key"), files)
    # What a phone makes of it, one step after the other, and if it misses one.
    raws = [o_.package.raw for o_ in (a, b, c)]
    t.equal([judge(raws[0], o.private, first, [o.ca.cert])[0], judge(raws[1], o.private, first, [o.ca.cert, new.cert], a.created)[0], judge(raws[2], o.private, b.cert, [new.cert, o.ca.cert], b.created)[0]], ["new"] * 3, "a phone that takes every step")
    t.equal([judge(x, o.private, first, [o.ca.cert])[0] for x in raws[1:]], ["other_ca"] * 2, "a phone from before step 1 refuses the later ones")
    t.equal(judge(raws[2], o.private, first, [o.ca.cert, new.cert], a.created)[0], "new", "a phone with step 1 can also take step 3")


@test(secs=6, namespace=False)
def tool_clock(t):
    """bok update: a clock that goes back or ahead, and a package from the far future in -out"""
    o = Office(t)
    first, = o.record(o.issue((-10, 300)))
    out = "updates/phone1.update"
    a = written(o, "the right time", o.run(), False, [first])
    o.template(tun={"mtu": 1280})
    b = written(o, "the clock went back by 20 hours", o.run(offset=-72000), False, [first], after=a.created, offset=-72000)
    t.equal(b.created, a.created + 1, "one second more than the last one")
    future = "clock: the last package was made at .+, more than a day in the future"
    o.template(tun={"mtu": 1285})
    refused(o, "the clock went back by 5 days", 1, future, offset=-5 * DAY)
    text = r"clock: behind the present certificate\. If the clock was wrong before, remove the first certificate from nodes/phone1\.crt and block it"
    o.template(tun={"mtu": 1290})
    refused(o, "before the present certificate", 1, text, offset=-11 * DAY)
    refused(o, "before the present certificate, with other groups", 1, text, groups="family", offset=-11 * DAY)
    c = written(o, "the clock is 20 hours ahead", o.run(offset=72000), False, [first], after=b.created, offset=72000)
    o.template(tun={"mtu": 1300})
    d = written(o, "the right time again", o.run(), False, [first], after=c.created)
    t.equal(d.created, c.created + 1, "one second more")
    o.template(tun={"mtu": 1310})
    e = written(o, "3 days ahead", o.run(offset=3 * DAY), False, [first], after=d.created, offset=3 * DAY)
    o.template(tun={"mtu": 1320})
    refused(o, "after a package that was made 3 days ahead", 1, future)
    # Without the state, the header of the package says the same, and without the package the state does.
    os.rename(f"{o.dir}/{out}.state", f"{o.dir}/kept.state")
    refused(o, "without the state", 1, future)
    os.rename(f"{o.dir}/kept.state", f"{o.dir}/{out}.state")
    os.rename(f"{o.dir}/{out}", f"{o.dir}/kept.update")
    refused(o, "without the package", 1, future)
    os.unlink(f"{o.dir}/{out}.state")
    written(o, "without both, as the document advises", o.run(), False, [first])
    t.check(e.created > o.now + 2 * DAY, "precondition")
    # A foreign file counts only if a CA has signed it and if it names this node.
    stranger, node = Authority("other-net"), x25519(o.private)
    far = o.now + 100 * DAY
    for what, raw in (("another CA", package(stranger, node, [o.key.secret], o.settings, cert=stranger.issue("phone1.bok", node, networks=["10.20.30.7/24"]), created=far)),
                      ("a wrong signature", package(o.ca, node, [o.key.secret], o.settings, cert=first, created=far, seed=stranger.seed)),
                      ("another node", package(o.ca, x25519(os.urandom(32)), [o.key.secret], o.settings, cert=first, created=far))):
        o.write(out, raw)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{o.dir}/{out}.state")
        written(o, f"a file from the future, {what}", o.run(), False, [first])
    o.write(out, package(o.ca, node, [o.key.secret], o.settings, cert=first, created=far))
    os.unlink(f"{o.dir}/{out}.state")
    refused(o, "a file from the future, signed for this node", 1, future)


# --- interruptions and several calls ---

def consistent(o, what, signed):
    """What must hold at every moment: a readable record that contains the certificate of the package, and a package that is
    complete. signed collects all certificates that were ever in the record."""
    t = o.t
    certs = o.certs()
    t.check(certs and all(c.public == x25519(o.private) for c in certs), f"{what}: the record is complete")
    missing = [c for c in signed if c not in [x.raw for x in certs]]
    t.equal(len(missing), 0, f"{what}: certificates that were lost")
    signed.update(c.raw for c in certs)
    if o.exists("updates/phone1.update"):
        x = o.open()
        t.check(x.cert.raw in [c.raw for c in certs], f"{what}: the certificate of the package is in the record")


@test(secs=20, cost=2, namespace=False)
def tool_interrupted(t):
    """bok update: ended after each file, and killed at 60 random moments: nothing is lost or half, and the next call finishes the work"""
    o = Office(t)
    first, = o.record(o.issue())
    a = written(o, "first", o.run(), False, [first])
    old = o.files()
    r = o.run(groups="family")
    new = o.files()
    t.equal(r.returncode, 0, "second")
    names_ = ("nodes/phone1.crt", "updates/phone1.update", "updates/phone1.update.state")
    for count in range(1, 3):
        for left in (False, True):
            for i, name in enumerate(names_):
                o.write(name, new[name] if i < count else old[name], 0o600 if i == 2 else 0o644)
                if left:    # a temporary file that was not renamed any more
                    o.write(name + ".tmp", b"half")
            certs, last = o.certs(), max(a.created, int.from_bytes(o.read(names_[1])[40:44], "big"))
            what = f"ended after {count} files{', with temporary ones' if left else ''}"
            x = written(o, what, o.run(groups="family"), False, certs, after=last)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f"{o.dir}/{names_[0]}.tmp")
            t.equal(len(o.certs()), 2, f"{what}: no further certificate was signed")
            files = o.files()
            nothing(o, f"{what}, then once more", o.run(groups="family"), files)
            t.check(x.cert.groups == ["family"], f"{what}: the package has the new certificate")
    # Killed. Each call needs a new certificate.
    signed, rng, ends = {c.raw for c in o.certs()}, random.Random(7), {"early": 0, "done": 0}
    begun = time.monotonic()
    t.equal(o.run(groups="x0").returncode, 0, "a call without a disturbance")
    usual = time.monotonic() - begun
    for i in range(60):
        p = subprocess.Popen([t.bok, *o.command(groups=f"x{i + 1}")], cwd=o.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, env={**os.environ, **o.environment})
        time.sleep(usual * rng.uniform(0.3, 1.1))
        ends["early" if p.poll() is None else "done"] += 1
        p.kill()
        p.wait()
        consistent(o, f"killed {i}", signed)
    t.note(**ends)
    t.check(ends["early"] >= 5, "precondition: enough calls were killed before their end")
    certs = o.certs()
    r = o.run(groups="last")
    t.equal((r.returncode, len(o.certs())), (0, len(certs) + 1), f"the next call works: {r.err}")
    consistent(o, "after all", signed)
    files = o.files()
    nothing(o, "and then there is nothing to do", o.run(groups="last"), files)


def judge_together(t, calls=8):
    """Several calls at the same time that all need a new certificate."""
    o = Office(t, f"together-{random.randrange(1 << 40)}")
    first, = o.record(o.issue())
    results = [None] * calls

    def call(i):
        results[i] = o.run(groups=f"group{i}", out=f"updates/{'phone1' if i % 2 else f'other{i}'}.update")
    threads = [threading.Thread(target=call, args=(i,)) for i in range(calls)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    t.equal([r.returncode for r in results], [0] * calls, f"exit codes: {[r.err for r in results if r.returncode][:2]}")
    certs = o.certs()
    t.equal(sorted(c.groups[0] for c in certs), sorted([f"group{i}" for i in range(calls)] + ["phones"]), "all certificates are in the record")
    for i in [1, *range(0, calls, 2)]:
        x = o.open(f"updates/{'phone1' if i % 2 else f'other{i}'}.update")
        t.check(x.cert.raw in [c.raw for c in certs], "each package has one of them")
    last = o.open()
    t.check(certs[0].groups != ["phones"] and last.cert.not_before >= first.not_before, "the newest one is the first")


@test(secs=6, cost=2, namespace=False)
def tool_together(t):
    """bok update: 8 calls at the same time for one node, no certificate gets lost. Records of several nodes in one directory"""
    judge_together(t)
    o = Office(t)
    nodes = [os.urandom(32) for _ in range(6)]
    for i, n in enumerate(nodes):
        o.record(o.issue(node=n, name=f"p{i}.bok", networks=[f"10.20.30.{40 + i}/24"]), name=f"nodes/p{i}.crt")
    out = [None] * 6

    def call(i):
        out[i] = o.run(cert=f"nodes/p{i}.crt", out=f"updates/p{i}.update", groups="new")
    threads = [threading.Thread(target=call, args=(i,)) for i in range(6)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    t.equal([r.returncode for r in out], [0] * 6, "six nodes at the same time")
    for i, n in enumerate(nodes):
        o.private = n
        t.equal(o.open(f"updates/p{i}.update").cert.name, f"p{i}.bok", f"package of p{i}")


@test(secs=14, namespace=False)
def tool_lock(t):
    """bok update waits for the lock of both directories, and does not overwrite a record that another program has changed"""
    o = Office(t)
    first, = o.record(o.issue())
    for name in ("nodes", "updates"):
        fd = os.open(f"{o.dir}/{name}", os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        done = []
        w = threading.Thread(target=lambda name=name, done=done: done.append((o.run(groups=f"after-{name}"), time.monotonic())))
        w.start()
        time.sleep(1.5)
        t.check(not done, f"{name} is locked: the program waits")
        # The record of now counts, not that of the call.
        if name == "nodes":
            o.record(second := o.issue((-3, 360)), first)
        freed = time.monotonic()
        os.close(fd)
        w.join()
        r, at = done[0]
        t.check(r.returncode == 0 and at - freed < 3, f"{name}: it goes on after {at - freed:.1f} s: {r.err!r}")
        t.check(second.raw in [c.raw for c in o.certs()], f"{name}: the certificate that came in the meantime is still there")
    both = Office(t, "same")
    both.record(both.issue(), name="phone1.crt")
    r = both.run(cert="phone1.crt", out="phone1.update", groups="a")
    t.equal(r.returncode, 0, f"both files in the present directory, so one lock: {r.err!r}")
    # Another program changes the record while the passphrase of the CA key is calculated, which takes long here.
    slow = Office(t, "slow", encrypted_ca(t, o.dir, iterations=25))
    for name in ("enc.crt", "enc.key"):
        shutil.copy(f"{o.dir}/{name}", f"{slow.dir}/{name.replace('enc', 'ca')}")
    first, = slow.record(slow.issue((-1 / 1440, 300)))
    begun = time.monotonic()
    r = slow.run(env={"NEBULA_CA_PASSPHRASE": PASSPHRASE})
    took = time.monotonic() - begun
    t.note(key_takes=round(took, 1))
    t.need(r.returncode == 0 and took > 0.8, f"precondition: the key takes long enough: {took:.1f} s, {r.err!r}")
    result, other = [], slow.issue((-1 / 1440, 200))
    w = threading.Thread(target=lambda: result.append(slow.run(env={"NEBULA_CA_PASSPHRASE": PASSPHRASE}, groups="b")))
    w.start()
    time.sleep(took * 0.5)
    slow.record(other, first)   # without the lock
    package_ = slow.read("updates/phone1.update")
    w.join()
    t.check(result[0].returncode == 1 and re.search(r"(?m)^bok: nodes/phone1\.crt: was changed by another program", result[0].err), f"a changed record: {result[0].returncode}, {result[0].err!r}")
    t.equal(([c.raw for c in slow.certs()], slow.read("updates/phone1.update") == package_), ([other.raw, first.raw], True), "record and package stay as they are")


PASSPHRASE = "correct horse battery staple"


def encrypted_ca(t, folder, iterations=1):
    """enc.crt and enc.key by bok-cert. The name of the CA and its key are not known to the suite, only the certificate."""
    r = t.run(t.bok_cert, "ca", "-name", "enc-net", "-encrypt", "-argon-iterations", str(iterations), "-argon-memory", "65536", "-argon-parallelism", "1", "-out-crt", "enc.crt", "-out-key", "enc.key", "-duration", "20000h", cwd=folder,
              env={**os.environ, "NEBULA_CA_PASSPHRASE": PASSPHRASE})
    t.need(r.returncode == 0, f"bok-cert ca -encrypt: {r.err}")
    # The seed comes back in the clear when bok-cert signs, but not to us: sign a certificate for each use.
    return EncryptedCA(t, f"{folder}/enc.crt", f"{folder}/enc.key")


class EncryptedCA(Authority):
    """Signs with bok-cert, because the suite cannot decrypt the key."""

    def __init__(self, t, crt, key):
        self.t, self.crt, self.key, self.count, self.seed = t, crt, key, 0, bytes(32)
        with open(crt) as f:
            label, raw = enroll.from_pem(f.read())[0]
        self.cert = enroll.parse_cert(2, raw)
        self.public = self.cert.public

    def issue(self, name, public, start=None, end=None, networks=(), groups=(), unsafe=(), **_):
        self.count += 1
        base = f"{self.key}-{self.count}"
        with open(base + ".pub", "w") as f:
            f.write(enroll.to_pem("NEBULA X25519 PUBLIC KEY", public))
        now = int(time.time())
        self.t.write("enc.offset", str(0))
        r = self.t.run(self.t.bok_cert, "sign", "-ca-crt", self.crt, "-ca-key", self.key, "-name", name, "-networks", ",".join(networks), "-groups", ",".join(groups), "-in-pub", base + ".pub", "-out-crt", base + ".crt",
                       "-duration", f"{max(3600, end - now)}s", env={**os.environ, "NEBULA_CA_PASSPHRASE": PASSPHRASE})
        self.t.need(r.returncode == 0, f"bok-cert sign: {r.err}")
        with open(base + ".crt") as f:
            return enroll.parse_cert(2, enroll.from_pem(f.read())[0][1])


@test(secs=8, namespace=False)
def tool_passphrase(t):
    """bok update: an encrypted CA key, with the passphrase from the environment and from a file. Neither appears anywhere"""
    t.secrets["the passphrase"] = PASSPHRASE.encode()
    o = Office(t)
    enc = Office(t, "enc", encrypted_ca(t, o.dir))
    shutil.copy(f"{o.dir}/enc.crt", f"{enc.dir}/ca.crt")
    shutil.copy(f"{o.dir}/enc.key", f"{enc.dir}/ca.key")
    first, = enc.record(enc.issue((0, 300)))
    env = {"NEBULA_CA_PASSPHRASE": PASSPHRASE}

    def works(what, *flags, **options):
        r = enc.run(*flags, groups=f"g{next(count)}", **options)
        t.check(r.returncode == 0, f"{what}: {r.err!r}")
        t.check(ed25519_verify(enc.ca.public, (c := enc.certs()[0]).signed, c.signature) and enc.open().cert.raw == c.raw, f"{what}: signed with this key")
    count = iter(range(100))
    refused(enc, "without a passphrase", 1, "CA key: needs a passphrase")
    works("from the environment", env=env)
    refused(enc, "a wrong one in the environment", 1, "CA key: wrong passphrase or damaged file", env={"NEBULA_CA_PASSPHRASE": "wrong"}, groups="w")
    enc.write("pass", PASSPHRASE + "\nnot this line\n", 0o600)
    works("from a file", "-ca-passphrase-file", "pass")
    works("the file wins", "-ca-passphrase-file", "pass", env={"NEBULA_CA_PASSPHRASE": "wrong"})
    enc.write("short", PASSPHRASE, 0o600)
    works("without a line break", "-ca-passphrase-file", "short")
    enc.write("wrong", "wrong\n", 0o600)
    refused(enc, "a wrong one in the file", 1, "CA key: wrong passphrase or damaged file", "-ca-passphrase-file", "wrong", groups="w")
    enc.write("open", PASSPHRASE + "\n", 0o604)
    refused(enc, "a file that everybody can read", 1, r"open: ", "-ca-passphrase-file", "open", groups="w")
    refused(enc, "no such file", 1, r"nowhere: ", "-ca-passphrase-file", "nowhere", groups="w")
    os.mkfifo(f"{enc.dir}/pipe")
    refused(enc, "a pipe", 1, r"pipe: ", "-ca-passphrase-file", "pipe", groups="w")
    r = enc.run(groups="g99")
    t.equal(r.returncode, 1, "still no passphrase, although others had one")
    # Nothing to do needs no key, so a timer finds out without it.
    enc.write("pass2", PASSPHRASE + "\n", 0o600)
    last = enc.certs()[0].groups[0]
    files = enc.files()
    r = enc.run("-ca-passphrase-file", "pass2", groups=last)
    nothing(enc, "nothing to do with an encrypted key", r, files)


@test(secs=6)
def tool_files(t):
    """bok update: a full disk, directories without permission, links, pipes, umask: exit code 1 and the old package, or correct files"""
    from lab import sh
    o = Office(t)
    first, = o.record(o.issue())
    a = written(o, "first", o.run(), False, [first])
    before = o.read("updates/phone1.update"), o.read("nodes/phone1.crt")
    # A full disk below updates.
    sh(f"mkdir {o.dir}/small && mount -t tmpfs -o size=16k tmpfs {o.dir}/small && cp {o.dir}/updates/* {o.dir}/small/")
    fd = os.open(f"{o.dir}/small/filler", os.O_WRONLY | os.O_CREAT)
    with contextlib.suppress(OSError):
        while os.write(fd, bytes(512)):
            pass
    os.close(fd)
    r = o.run(out="small/phone1.update", groups="family")
    t.check(r.returncode == 1 and r.err.startswith("bok: "), f"a full disk: {r.returncode}, {r.err!r}")
    t.equal(o.read("small/phone1.update"), before[0], "the old package is unchanged")
    os.unlink(f"{o.dir}/small/filler")
    certs = o.certs()
    r = o.run(out="small/phone1.update", groups="family")
    t.equal((r.returncode, len(o.certs()), o.open("small/phone1.update").cert.raw), (0, len(certs), certs[0].raw), f"with room again: the certificate in the record is used, {r.err!r}")
    # Root of a namespace ignores permissions, unless it gives up its rights.
    plain = ["setpriv", "--bounding-set", "-all", "--inh-caps", "-all"]
    o.record(first)
    for name in ("updates", "nodes"):
        os.chmod(f"{o.dir}/{name}", 0o555)
        r = o.run(groups="other", prefix=plain)
        t.check(r.returncode == 1 and r.err.startswith("bok: "), f"{name} cannot be written: {r.returncode}, {r.err!r}")
        t.equal(o.read("updates/phone1.update"), before[0], f"{name} cannot be written: the old package")
        os.chmod(f"{o.dir}/{name}", 0o755)
        o.record(first)
    # Pipes and directories in place of files are refused and never block.
    for flag in ("-ca-crt", "-ca-key", "-keys"):
        os.mkfifo(f"{o.dir}/{flag}.pipe")
        r = o.run(flag, f"{o.dir}/{flag}.pipe")
        t.check(r.returncode == 1 and "pipe: " in r.err, f"{flag} is a pipe: {r.returncode}, {r.err!r}")
    os.mkfifo(f"{o.dir}/nodes/pipe.crt")
    refused(o, "the record is a pipe", 1, r"nodes/pipe\.crt: ", cert="nodes/pipe.crt")
    # The lighthouse runs as another user, so the package must be readable for all, whatever the umask is.
    for mask in ("077", "000"):
        r = t.run("sh", "-c", f'umask {mask}; exec "$@"', "sh", t.bok, *o.command(groups=f"mask{mask}"), cwd=o.dir, env={**os.environ, **o.environment})
        t.equal((r.returncode, *(oct(stat.S_IMODE(os.stat(f"{o.dir}/{n}").st_mode)) for n in ("nodes/phone1.crt", "updates/phone1.update", "updates/phone1.update.state"))), (0, "0o644", "0o644", "0o600"), f"umask {mask}: modes, {r.err!r}")
    t.check(o.open().created > a.created, "and the package is a new one")


@test(secs=10, namespace=False)
def tool_foreign_links(t):
    """Somebody who may write in the directories puts a link in the place of a temporary file: neither mode nor content of the file behind it change"""
    o = Office(t)
    control, seen = t.path("control"), []
    for name, mode in (("nodes/phone1.crt", 0o600), ("updates/phone1.update", 0o600), ("updates/phone1.update.state", 0o640)):
        o.record(o.issue())
        victim = o.write("victim", "somebody's file", mode)
        with open(control, "w") as f:   # flushing takes long, so there is time for the exchange
            f.write(json.dumps({"fsync": 0.4, "fdatasync": 0.4}))
        done, path = threading.Event(), f"{o.dir}/{name}.tmp"

        def exchange():
            while not done.is_set():
                if os.path.exists(path) and not os.path.islink(path):
                    os.symlink(victim, path + ".link")
                    os.rename(path + ".link", path)
                    seen.append(name)
                    return
                time.sleep(0.001)
        w = threading.Thread(target=exchange)
        w.start()
        r = o.run(groups=f"new{len(seen)}", prefix=[sys.executable, "-B", f"{LIB}/trace.py", t.path("trace"), control])
        done.set()
        w.join()
        t.equal((oct(stat.S_IMODE(os.stat(victim).st_mode)), o.read("victim")), (oct(mode), b"somebody's file"), f"{name}.tmp: mode and content of the foreign file (exit code {r.returncode})")
        for f in (name, name + ".tmp"):
            if os.path.islink(f"{o.dir}/{f}"):
                os.unlink(f"{o.dir}/{f}")
    t.equal(len(seen), 3, f"precondition: the links were in place in time: {seen}")


@test(secs=4, namespace=False)
def tool_keeps_record(t):
    """A record behind a link stays behind it. One under the name of a file that the program writes itself is refused"""
    o = Office(t)
    first, = o.record(o.issue(), name="nodes/real.crt")
    os.symlink("real.crt", f"{o.dir}/nodes/phone1.crt")
    r = o.run(groups="family")
    record = o.certs("nodes/real.crt")
    t.equal((r.returncode, os.path.islink(f"{o.dir}/nodes/phone1.crt"), len(record)), (0, True, 2), f"a link as record: the file behind it has the new certificate, {r.err!r}")
    out = "updates/x.update"
    for cert in (out, f"{out}.state", f"{out}.tmp", f"{out}.state.tmp", f"updates/../{out}.state", f"./{out}.tmp"):
        for groups in ("phones", "family"):     # without and with a new certificate
            for f in os.listdir(f"{o.dir}/updates"):
                os.unlink(f"{o.dir}/updates/{f}")
            o.record(first, name=cert)
            r = o.run(cert=cert, out=out, groups=groups)
            left = o.read(cert) if o.exists(cert) else b""
            t.check(r.returncode == 2 and r.err == "bok: -cert: is one of the files that are written for -out\n" and left == first.pem.encode(), f"-cert {cert}, groups {groups}: refused, and the record is unchanged: {r.returncode}, {r.err!r}")


@test(secs=4, namespace=False)
def tool_record(t):
    """The record works with the other commands: bok enroll -cert, bok-cert print, bok invite -list"""
    o = Office(t)
    phone = enroll.Phone("phone1.bok", node=o.private)
    certs = o.record(o.issue(groups=("newest",)), o.issue((-40, 300)), o.issue((-300, -2)))
    o.write("request.txt", phone.request.text)
    o.write("plain.yml", json.dumps(base_config()))
    r = t.run(t.bok, "enroll", "-template", "plain.yml", "-out", "x.reply", "-cert", "nodes/phone1.crt", "-check", phone.request.code, "request.txt", cwd=o.dir, input=b"", start_new_session=True)
    if t.check(r.returncode == 0, f"bok enroll -cert with a record: {r.err!r}"):
        t.equal(phone.open(o.read("x.reply").decode()).cert.raw, certs[0].raw, "it takes the first certificate")
    o.record(certs[0], o.issue(name="phone2.bok", node=os.urandom(32), networks=["10.20.30.8/24"]), name="nodes/mixed.crt")
    r = t.run(t.bok, "enroll", "-template", "plain.yml", "-out", "y.reply", "-cert", "nodes/mixed.crt", "-check", phone.request.code, "request.txt", cwd=o.dir, input=b"", start_new_session=True)
    t.check(r.returncode == 1 and "more than one certificate" in r.err, f"bok enroll -cert with certificates of two nodes: {r.err!r}")
    r = t.run(t.bok_cert, "print", "-path", "nodes/phone1.crt", cwd=o.dir)
    t.equal([c.fingerprint.hex() in r.out for c in certs], [True] * 3, "bok-cert print shows all fingerprints")
    os.mkdir(f"{o.dir}/phones", 0o700)
    o.record(*certs, name="phones/phone1.crt")
    r = t.run(t.bok, "invite", "-list", cwd=o.dir)
    t.equal((r.returncode, [c.fingerprint.hex() in r.out for c in certs]), (0, [True] * 3), f"bok invite -list shows all fingerprints: {r.err!r}")


# --- the suite's own program ---

@test(secs=40, cost=2, namespace=False)
def own_tool(t):
    """The checks of bok update with the suite's own program, and with mistakes in it that they must find"""
    t.bok = MODEL
    os.environ["BOK_REAL"] = f"{t.root}/build/bin/bok"

    def attempt(fault, judge_, *args):
        j = Judge(t)
        j.environment = {"BOK_MODEL_FAULTS": fault}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(Abort, enroll.EnrollError, OSError):
            judge_(j, *args)
        return j.failures
    for judge_ in (judge_written, judge_together):
        t.equal(attempt("", judge_)[:5], [], f"{judge_.__name__} without a mistake")
    for fault, judge_ in (("forgets", judge_written), ("time", judge_written), ("no lock", judge_together)):
        t.check(attempt(fault, judge_), f"the checks find the mistake {fault!r}")

