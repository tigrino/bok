"""Invitations of phones (DESIGN 14, ARCHITECTURE 7.3). The suite's own implementation in
lib/enroll.py creates what the library opens and opens what the program shows. The QR codes are
read back from the drawings in a pseudo terminal, see lib/screen.py."""
import copy
import json
import os
import re
import select
import shutil
import signal
import stat
import statistics
import sys
import termios
import time

import enroll
import qr
import simple_yaml
import wire
from enroll import (INVITE, Authority, Collector, EnrollError, Phone, content, invitation, new_password, open_invitation, pack_invitation, reply, seal,
                    sign_content, split_parts, to_text, x25519)
from harness import Abort, find_secrets, forms, test
from library import Host, base_config, put
from screen import Screen
from test_config import KEYED, Checker
from test_docs import follow_setup, section, workshop
from test_enroll import CHECK, CONFIG, INVALID_NAMES, KEY, PASSPHRASE, Desk, Network, Terminal, wrong_contents

LIB = os.path.dirname(os.path.abspath(enroll.__file__))
SIGN = "Type yes to sign: "
STOPPED = "stopped, nothing was signed"
SEEN = "If somebody else could have seen the codes, first block this certificate on all lighthouses, then change the network key."
SCAN = "Scan this with the app. Enter ends it."
SMALL = "The window is too small."
HALF_BLOCKS = "\u2580\u2584\u2588"


def library(t):
    """A host whose library knows the invitations. Without the field, it has none (14.5)."""
    host = Host(t)
    if "invite" not in host.json("bok_version"):
        t.skip("the library has no invitations yet")
    t.equal(host.json("bok_version")["invite"], 1, "version of the format")
    return host


def program(t):
    if "unknown command" in t.run(t.bok, "invite", "-h").err:
        t.skip("the program has no bok invite yet")


def node_key(t):
    """A private key that must not appear in any output."""
    node = os.urandom(32)
    t.secrets.update(forms("node key", node))
    return node


def keep_secret(t, text):
    """The same for the text of an invitation: every piece of 14 characters is found."""
    t.secrets.update({f"invitation from {i}": text[i:i + 14].encode() for i in range(10, len(text) - 14)})
    return text


def opened(host, text, scanned=1, password=None, known=None):
    r = host.call("bok_invite_open", text, scanned, password, known)
    # The result contains the keys by purpose, an error does not.
    if '"code"' not in r[:12]:
        host.t.outputs = [x for x in host.t.outputs if x[1] != r.encode()]
    return json.loads(r)


def refused(host, what, code, text, scanned=1, password=None, known=None, error=".+"):
    r, t = opened(host, text, scanned, password, known), host.t
    t.equal(sorted(r), ["code", "error"], f"{what}: fields")
    t.equal(r.get("code"), code, f"{what}: code, {str(r)[:300]}")
    t.check(re.fullmatch(error, r.get("error", "")), f"{what}: text {r.get('error')!r}")


# --- the suite's own implementation ---

@test(secs=3, namespace=False)
def own_checks(t):
    """The suite's own implementation: known values, refusal of changed texts, parts, terminal and YAML"""
    # RFC 8439, section 2.8.2, because the reply of section 13 needs no additional data.
    text = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    tag = wire._cipher(wire._AEAD, bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647"), text, additional=bytes.fromhex("50515253c0c1c2c3c4c5c6c7"))[1]
    t.equal(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691", "ChaCha20-Poly1305 with additional data")
    ca, node, password = Authority(), os.urandom(32), new_password()
    t.check(re.fullmatch(CHECK, password), f"form of the password: {password}")

    def fails(what, codes, *args):
        try:
            open_invitation(*args)
            got = "accepted"
        except EnrollError as e:
            got = e.code
        t.check(got in codes.split(), f"{what}: {codes}, got {got}")
    plain, locked = invitation(node, ca, KEY[:2], CONFIG), invitation(node, ca, KEY[:2], CONFIG, password)
    for o in (open_invitation(plain, True), open_invitation(plain, True, "x"), open_invitation(locked, False, password.lower().replace("-", " ").replace("0", "o").replace("1", "l")),
              open_invitation(locked, True, password, [ca.cert.fingerprint])):
        t.equal((o.hash, o.keys, o.config, o.cert.networks), (node, KEY[:2], CONFIG, ["10.20.30.7/24"]), "content")
    fails("not encrypted", "not_encrypted", plain, False)
    fails("no password", "password_needed", locked, False)
    fails("another password", "password_wrong", locked, False, new_password())
    fails("another CA", "other_ca", plain, True, None, [Authority().cert.fingerprint])
    fails("a reply", "format", reply(Phone().request, ca, KEY[:1], CONFIG), True)
    for text, scanned, codes in ((plain, True, "format other_ca"), (locked, False, "password_wrong")):
        raw = enroll.from_text("bokinv", text)
        for at in range(1, len(raw), 9):
            bad = bytearray(raw)
            bad[at] ^= 4
            fails(f"changed byte {at}", codes, to_text("bokinv", bytes(bad)), scanned, password)
    # The receiver of the parts.
    parts, other, c = split_parts(plain), split_parts(locked, "ABCD"), Collector()
    t.equal([c.add(p) for p in parts[3:] + parts[2:4] + parts[:3]][-1], plain, "parts in another order, some of them twice")
    c = Collector()
    t.equal([c.add(p) for p in (parts[0], parts[1], *other, *parts)].count(None), len(other) + len(parts), "another ID begins a new collection")
    t.equal(max(map(len, split_parts("x" * 84 * 64))), 104, "longest part")
    # The terminal, with the larger QR code that bok enroll draws.
    desk, q = Desk(t), Phone().request
    r = desk.run(q.text, "-name", "phone", "-check", q.code, "-qr")
    t.need(r.returncode == 0, f"bok enroll -qr: {r.err}")
    t.outputs.pop()  # the drawing is the reply itself
    lines = re.findall(r"\x1b\[[\d;]+m[ \u2580\u2584\u2588]+\x1b\[0m", r.out)
    width, screen = len(re.sub(r"\x1b\[[\d;]*m", "", lines[0])), Screen(200, 100)
    for piece in ("\x1b[?1049h\x1b[2", "J\x1b[H", *re.findall("(?s).{1,50}", "\r\n".join(lines)), "\x1b[H", "\x1b[2J\x1b[?1049l"):
        screen.feed(piece)
    t.equal((len(screen.frames), screen.exposed, screen.alternate, screen.unknown), (1, [False, True, False], False, set()), "states of the terminal")
    grid = screen.frames[0].modules(width, len(lines))
    t.equal(qr.decode([row[4:width - 4] for row in grid[4:width - 4]])[1], desk.read("out.reply").strip(), "QR code by its colours")
    small = Screen(10, 2)
    small.feed("0123456789\r\nabcdefghijk\r\n\x1b[1;3Hxyz\x1b[1;4H\x1b[K")
    t.equal((small.lines, small.scrolled[False]), (["k x", ""], ["0123456789", "abcdefghij"]), "wrapping, scrolling, moving, erasing")
    config = {"a": [{"x": 1, "y": ["b,c", {"d": "e: #f"}]}, [2, "3"]], "2001:db8::1": {"k": True, "l": None}, "m": {}}
    t.equal(simple_yaml.load(json.dumps(config)), config, "YAML in one line")
    t.equal(simple_yaml.load('a:\n    - x: 1 # one\n      "y": ["b,c", {d: \'e: #f\'}]\n    - - 2\n      - "3"\n2001:db8::1:\n  k: true\n  l:\nm: {}\n'), config, "YAML in lines")


# --- the library ---

@test(secs=4)
def open_content(t):
    """Correct invitations of the suite: everything arrives unchanged and is accepted by bok_check"""
    host = library(t)
    config = "# für alle Telefone\n" + json.dumps(base_config(), indent=1) + "\n"
    old, new = Authority("old-net"), Authority("new-net")
    for what, name, cas, keys in (("simple", "phone", [new.cert], KEY[:1]), ("four CAs and keys", "電話", [old.cert, new.cert, Authority("c").cert,
                                  Authority("d").cert], KEY[:4]), ("signer last", "phone", [old.cert, new.cert], KEY[1::-1])):
        node, password = node_key(t), new_password()
        for locked in (None, password):
            text = invitation(node, new, keys, config, locked, cas=cas, name=name, groups=["phones", "x"], created=1700000000)
            for scanned, known in ((1, None), (1, ""), (1, new.cert.pem), (0, old.cert.pem + new.cert.pem)):
                if not locked and not scanned:
                    continue
                r = opened(host, text, scanned, locked, known)
                t.need("error" not in r, f"{what}: accepted: {str(r)[:200]}")
                t.equal(sorted(r), ["ca_check", "config", "created", "keys", "known", "network", "pki"], "fields as from bok_enroll_open")
                t.equal((r["network"], r["ca_check"], r["known"], r["created"]), ("new-net", new.cert.code, bool(known), "2023-11-14T22:13:20Z"), f"{what}: network")
                t.check(r["config"] == config, f"{what}: configuration unchanged")
                t.equal(r["keys"], "".join(wire.key_text(k) + "\n" for k in keys), f"{what}: network keys in their order")
                t.equal((r["pki"]["ca"], r["pki"]["key"]), ("".join(c.pem for c in cas), enroll.to_pem("NEBULA X25519 PRIVATE KEY", node)), f"{what}: CAs and private key")
        c = host.check(r["config"], r["keys"], json.dumps(r["pki"]))
        t.equal((c.get("networks"), c.get("certificate", {}).get("name")), (["10.20.30.7/24"], name), f"{what}: bok_check: {str(c)[:200]}")
    # The password as people type it, and white space in the text.
    for typed in (password.lower(), password.replace("-", ""), password.replace("-", " ").replace("0", "O").replace("1", "I"),
                  f" {password.lower().replace('1', 'l').replace('0', 'o')}\n", "-".join(password)):
        t.check("error" not in opened(host, text, 0, typed), "the password in another way of writing")
    spaced = "\r\n\t ".join(text[i:i + 7] for i in range(0, len(text), 7)) + "\n\u00a0\n"
    t.check("error" not in opened(host, spaced, 0, password), "a text with white space")
    t.check("error" not in opened(host, pack_invitation(open_invitation(text, False, password).plain), 1, "any"), "without encryption, a password is ignored")
    t.check("error" not in opened(Host(t, "second"), text, 0, password), "another process")


@test(secs=6)
def open_codes(t):
    """Every row of the tables of checks and errors (14.2), and their order"""
    host = library(t)
    ca, node, password = Authority(), node_key(t), new_password()
    good, locked = invitation(node, ca, KEY[:1], CONFIG), invitation(node, ca, KEY[:1], CONFIG, password)
    raw, cipher = (enroll.from_text("bokinv", x) for x in (good, locked))
    t.check("error" not in opened(host, good) and "error" not in opened(host, locked, 0, password), "precondition: the unchanged texts are accepted")

    def bad(what, code, *args, **options):
        refused(host, what, code, *args, **options)
    # Step 1.
    phone, other_kind = Phone(), "not an invitation of Bok"
    for what, text, error in (
            ("empty", "", other_kind), ("NULL", None, other_kind), ("other text", "hello", other_kind), ("reply", reply(phone.request, ca, KEY[:1], CONFIG), other_kind),
            ("request", phone.request.text, other_kind), ("one part", split_parts(good)[0], other_kind), ("text before it", "hello " + good, other_kind),
            ("ten digits", good.replace("1:", "1234567890:", 1), other_kind), ("too long", good + " " * 65536, "longer than 64 KiB"),
            ("padding", good + "=", "damaged"), ("other alphabet", good + "+/", "damaged"), ("text behind it", good + "\nregards!", "damaged"),
            ("nothing behind the prefix", "bokinv1:", "damaged"), ("form 2", to_text("bokinv", b"\2" + raw[1:]), "damaged"), ("form 255", to_text("bokinv", b"\xff" + raw[1:]), "damaged"),
            ("encrypted, 32 bytes", to_text("bokinv", cipher[:32]), "damaged"), ("only the form", to_text("bokinv", b"\0"), "damaged|content: .+")):
        for secret in (None, password):
            bad(what, "format", text, 1, secret, error=error)
    for version in ("2", "0", "01", "999999999"):
        for text in (good, locked):
            bad(f"version {version}", "version", text.replace("1:", version + ":", 1), 0, error="made for another version of Bok")
    # Step 2: a file or a message must be encrypted, whatever else is given.
    for secret, known in ((None, None), (password, None), (password, ca.cert.pem), (None, ca.cert.pem)):
        bad("open text that was not scanned", "not_encrypted", good, 0, secret, known, "the invitation is not encrypted, it must be scanned from the screen")
    # Steps 3 and 4.
    for scanned in (0, 1):
        for secret in (None, ""):
            bad("no password", "password_needed", locked, scanned, secret, error="the invitation needs a password")
        for what, secret in (("another one", new_password()), ("15 characters", password[:-1]), ("17 characters", password + "0"), ("a letter that does not occur", password[:-1] + "U"),
                             ("two groups exchanged", "-".join(password.split("-")[i] for i in (1, 0, 2, 3))), ("not ASCII", "ä" * 16), ("a long text", "0" * 100000)):
            bad(f"password, {what}", "password_wrong", locked, scanned, secret, error="wrong password, or the invitation is damaged")
    for what, at in (("salt", 3), ("ciphertext", 40), ("tag", -1)):
        changed = bytearray(cipher)
        changed[at] ^= 1
        bad(f"changed {what}", "password_wrong", to_text("bokinv", bytes(changed)), 0, password)
    signed = open_invitation(good, True).plain
    for what, additional in (("without additional data", b""), ("with that of the other form", b"\0")):
        bad(f"encrypted {what}", "password_wrong", pack_invitation(signed, password, additional=additional), 0, password)
    t.check("error" not in opened(host, pack_invitation(signed, password), 0, password), "precondition: with the right one it opens")
    # Steps 5 to 9. All other faults of the content are in open_hostile.
    bad("encrypted garbage", "format", pack_invitation(b"hello", password), 0, password, error="content: .+|damaged")
    other, same_name = Authority("other-net"), Authority(ca.cert.name)
    same_key = Authority(ca.cert.name, ca.seed, ca.cert.not_before, ca.cert.not_after + 1)
    for what, signer in (("another CA", other), ("another CA of the same name", same_name), ("another certificate for the same CA key", same_key)):
        for secret in (None, password):
            text = invitation(node, signer, KEY[:1], CONFIG, secret, cas=[signer.cert, ca.cert])
            bad(what, "other_ca", text, 1, secret, ca.cert.pem, "not signed by a CA of this network")
            t.equal(opened(host, text, 1, secret).get("known"), False, f"{what}: without known_ca it is a new network")
    for what, known in (("text", "hello"), ("private key", t.add_pem("CA key", ca.key_pem)), ("damaged", ca.cert.pem[:80])):
        bad(f"known_ca, {what}", "ca", good, 1, None, known, "known_ca: not usable")
    unsigned = pack_invitation(signed[:-64] + bytes(64))
    bad("signature", "other_ca", unsigned, error="not signed by a CA of this network")
    # Order: the earlier step decides.
    wrong_cert = content(node, [ca.cert], ca.issue("phone", Phone().request.node, networks=["10.20.30.7/24"]), KEY[:1], CONFIG)
    bad("form before encryption", "format", to_text("bokinv", b"\2" + raw[1:]), 0)
    bad("encryption before the content", "not_encrypted", to_text("bokinv", b"\0hello"), 0)
    bad("password before the ciphertext", "password_needed", to_text("bokinv", b"\1" + bytes(32)), 0)
    bad("password before the content", "password_wrong", pack_invitation(b"hello", password), 0, new_password())
    bad("password before known_ca", "password_wrong", locked, 0, new_password(), "hello")
    bad("content before known_ca", "format", to_text("bokinv", b"\0hello"), 1, None, "hello")
    bad("known_ca before the signature", "ca", unsigned, 1, None, "hello")
    bad("signature before the certificate", "other_ca", pack_invitation(wrong_cert + bytes(64)))
    bad("certificate last", "format", pack_invitation(sign_content(ca, wrong_cert, INVITE)))


@test(secs=8, cost=2)
def open_hostile(t):
    """Contents with one fault each, open and encrypted. Everything wrong is refused"""
    host = library(t)
    ca, node, password = Authority(), node_key(t), new_password()
    cert = ca.issue("phone", x25519(node), networks=["10.20.30.7/24"])

    def attempt(what, code, plain):
        for secret, known in ((None, None), (None, ca.cert.pem), (password, ca.cert.pem)):
            refused(host, f"{what}, known_ca {bool(known)}", code, pack_invitation(plain, secret), int(not secret), secret, known)
    form = content(node, [ca.cert], cert, KEY[:1], CONFIG)
    signed = sign_content(ca, form, INVITE)
    t.check("error" not in opened(host, pack_invitation(signed)), "precondition: the correct content is accepted")
    for what, signature in (("no signature", bytes(64)), ("signature without context", enroll.ed25519_sign(ca.seed, form)), ("another CA", enroll.ed25519_sign(os.urandom(32), form, INVITE)),
                            ("context of a reply", enroll.ed25519_sign(ca.seed, form, b"bok enroll reply 1")), ("another context", enroll.ed25519_sign(ca.seed, form, b"bok invite 2")),
                            ("signature of the text with its form", enroll.ed25519_sign(ca.seed, b"\0" + form, INVITE)), ("signature of the certificate", cert.signature)):
        attempt(what, "other_ca", form + signature)
    # The first bytes are the node key. The signature is checked before the certificate.
    for what, at in (("node key", 5), ("time", 34), ("network key", len(form) - len(CONFIG.encode()) - 5), ("configuration", len(form) - 3)):
        changed = bytearray(signed)
        changed[at] ^= 1
        attempt(f"changed {what}", "other_ca", bytes(changed))
    for what, plain in wrong_contents(ca, node, x25519(node), INVITE):
        attempt(what, "format", sign_content(ca, plain, INVITE))
    for n in range(0, 420, 13):
        attempt(f"content of {n} bytes", "format", signed[:n])
    t.check(host.alive(), "the process survived all of them")


@test(secs=5, cost=6)
def open_damaged(t):
    """Every beginning of a text and every changed character: an error. Random and huge texts as well"""
    host = library(t)
    ca, password, count = Authority(), new_password(), {}
    good = [(invitation(node_key(t), ca, KEY[:1], "bok: {}\n", secret), int(not secret), secret) for secret in (None, password)]

    def attempts(rows):
        """Many calls at the same time, because each password costs some 10 ms."""
        for at in range(0, len(rows), 48):
            running = [(what, host.begin_call("bok_invite_open", text, scanned, secret, None)) for what, text, scanned, secret in rows[at:at + 48]]
            for what, p in running:
                r = json.loads(p.get(30))
                count[r.get("code")] = count.get(r.get("code"), 0) + 1
                t.check(r.get("code") not in (None, "internal"), f"{what}: {str(r)[:150]}")
    for text, *how in good:
        t.check("error" not in opened(host, text, *how), "precondition: the unchanged text is accepted")
        attempts([(f"first {n} characters", text[:n], *how) for n in range(len(text))])
        attempts([(f"changed character {i}", text[:i] + ("A" if text[i] != "A" else "B") + text[i + 1:], *how) for i in range(len(text))])
        attempts([(f"without character {i}", text[:i] + text[i + 1:], *how) for i in range(0, len(text), 5)])
    before = host.do("resources")["memory"]
    attempts([(what, text, scanned, password) for scanned in (0, 1) for what, text in (
        ("10 MB", "bokinv1:" + "A" * 10_000_000), ("10 MB of white space", " " * 10_000_000), ("64 KiB, open", ("bokinv1:" + "A" * 65536)[:65536]),
        ("64 KiB, encrypted", ("bokinv1:AQ" + "A" * 65536)[:65536]), ("many colons", ":" * 60000),
        *(("random bytes", to_text("bokinv", bytes([i % 2]) + os.urandom(i))) for i in range(150)))])
    after = host.do("resources")["memory"]
    t.note(codes=count, memory_before=round(before), memory_after=round(after))
    t.check(after - before < 100, f"memory grew from {before:.0f} to {after:.0f} MiB")
    t.check(all("error" not in opened(host, *x) for x in good), "the unchanged texts are still accepted")


@test(secs=3)
def trust(t):
    """The attacks in ARCHITECTURE 7.3: exchanged files, foreign networks, replies as invitations and the reverse"""
    host = library(t)
    ca, evil, node, password = Authority("example-net"), Authority("example-net"), node_key(t), new_password()
    # The attacker exchanges the file. He does not know the password that the user hears.
    for what, text, code in (("without encryption", invitation(node, evil, KEY[:1], CONFIG), "not_encrypted"),
                             ("with a password of his own", invitation(node, evil, KEY[:1], CONFIG, new_password()), "password_wrong")):
        for known in (None, ca.cert.pem):
            refused(host, f"exchanged file {what}", code, text, 0, password, known)
    # His network has the same name. It never replaces the settings of the known one.
    for cas in ([evil.cert], [evil.cert, ca.cert], [ca.cert, evil.cert]):
        text = invitation(node, evil, KEY[:1], CONFIG, cas=cas)
        refused(host, f"network of the same name, {len(cas)} CAs", "other_ca", text, 1, None, ca.cert.pem)
        r = opened(host, text)
        t.equal((r.get("known"), r.get("network"), r.get("ca_check")), (False, "example-net", evil.cert.code), "without known_ca it opens as a new network")
    # Reply and invitation contain almost the same. The signature of one is not valid for the other.
    phone = Phone("phone", node)
    inner = enroll.hpke_open(phone.encryption, b"bok enroll reply 1" + phone.request.hash, enroll.from_text("bokrep", reply(phone.request, ca, KEY[:1], CONFIG))[8:])
    same = node + inner[32:-64]
    for what, text in (("content of a reply", pack_invitation(inner)), ("signature of a reply", pack_invitation(sign_content(ca, same, b"bok enroll reply 1"))),
                       ("signature of a certificate", pack_invitation(sign_content(ca, same, None)))):
        refused(host, f"{what} as an invitation", "other_ca", text, 1, None, ca.cert.pem)
    t.check("error" not in opened(host, pack_invitation(sign_content(ca, same, INVITE)), 1, None, ca.cert.pem), "precondition: with its own signature it opens")
    r = json.loads(host.call("bok_enroll_open", phone.state, seal(phone.request, sign_content(ca, inner[:-64], INVITE)), ca.cert.pem))
    t.equal(r.get("code"), "other_ca", "signature of an invitation as a reply")
    r = json.loads(host.call("bok_enroll_open", phone.state, invitation(node, ca, KEY[:1], CONFIG), None))
    t.equal(r, {"code": "format", "error": "not a reply of Bok"}, "an invitation as a reply")
    # A change of the CA, an invitation that is shown again, and a stored CA that has expired.
    new = Authority("example-net")
    r = opened(host, invitation(node, ca, KEY[:1], CONFIG, cas=[ca.cert, new.cert]), 1, None, ca.cert.pem)
    r = opened(host, invitation(node, new, KEY[:1], CONFIG), 1, None, r["pki"]["ca"])
    t.equal((r.get("known"), r.get("ca_check")), (True, new.cert.code), "a CA that an earlier invitation has introduced")
    times = [opened(host, invitation(node, ca, KEY[:1], CONFIG, created=1790000000 + i))["created"] for i in range(2)]
    t.check(times[0] < times[1], f"time of creation tells an old one from a new one: {times}")
    expired = Authority("example-net", start=1700000000, end=1700003600)
    cert = expired.issue("phone", x25519(node), 1700000000, 1700003600, ["10.20.30.7/24"])
    r = opened(host, invitation(node, expired, KEY[:1], CONFIG, cert=cert), 1, None, expired.cert.pem)
    t.equal(r.get("known"), True, f"a stored CA that has expired is accepted: {str(r)[:200]}")
    t.equal(host.check(json.dumps(base_config()), r["keys"], json.dumps(r["pki"])).get("code"), "cert_expired", "and bok_check reports it")


# --- the program: a directory, and a window that is read back ---

def utc(seconds):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(seconds))


class Office(Desk):
    """The directory for bok invite. By default it contains the certificates of a lighthouse and
    a laptop, 10.20.30.1 and 10.20.30.2. The CA is older than a year, so certificates can be too."""

    def __init__(self, t, name="office", nodes=True):
        self.t, self.dir, self.home = t, t.path(name), t.path(name + "-home")
        os.makedirs(self.dir)
        os.makedirs(self.home)
        self.ca = Authority("example-net", start=int(time.time()) - 400 * 86400)
        self.write("ca.crt", self.ca.cert.pem)
        self.write("ca.key", t.add_pem("CA key", self.ca.key_pem), 0o600)
        self.key = t.add_key(wire.Key())
        self.write("keys", self.key.text + "\n", 0o600)
        self.use()
        if nodes:
            self.sign("lighthouse", 1)
            self.sign("laptop", 2)

    @classmethod
    def adopt(cls, t, folder):
        """For a directory whose files come from somewhere else."""
        o = cls.__new__(cls)
        o.t, o.dir, o.home = t, folder, t.path("home")
        os.makedirs(o.home)
        return o

    def use(self, first="10.20.30.1", at=("203.0.113.10:23817",), **options):
        """Writes phone.yml with one lighthouse. Options replace whole sections."""
        self.config = {"static_host_map": {first: list(at)}, "lighthouse": {"hosts": [first]}, "firewall": base_config()["firewall"], "bok": {}, **options}
        self.template = "# for all phones\n" + json.dumps(self.config, indent=1) + "\n"
        self.write("phone.yml", self.template)

    def sign(self, name, networks, phone=False, ca=None, file=None, **options):
        """The certificate of a node, or with phone that of a phone. A number is the end of the address."""
        networks = [f"10.20.30.{networks}/24"] if isinstance(networks, int) else networks
        c = (ca or self.ca).issue(name, x25519(os.urandom(32)), networks=networks, **options)
        if phone:
            os.makedirs(f"{self.dir}/phones", mode=0o700, exist_ok=True)
        self.write(file or (f"phones/{c.fingerprint.hex()}.crt" if phone else f"{name}.crt"), c.pem, 0o600 if phone else 0o644)
        return c

    def copy(self, name):
        """The same directory again. Runs in one directory exclude each other."""
        o = copy.copy(self)
        o.dir, o.home = self.t.path(name), self.t.path(name + "-home")
        shutil.copytree(self.dir, o.dir)
        os.makedirs(o.home)
        return o

    def phones(self):
        """The certificates in the directory phones."""
        folder = f"{self.dir}/phones"
        return [enroll.parse_cert(2, enroll.from_pem(self.read(f"phones/{f}"))[0][1]) for f in os.listdir(folder)] if os.path.isdir(folder) else []

    def files(self):
        found = {}
        for folder in (self.dir, self.home):
            for d, _, names in os.walk(folder):
                for n in names:
                    try:
                        with open(f"{d}/{n}", "rb") as f:
                            found[os.path.relpath(f"{d}/{n}", self.dir)] = f.read()
                    except PermissionError:
                        found[n] = b"not readable"
        return found

    def keeps_quiet(self, what, *more):
        """No secret in any file except those that contain one by purpose."""
        # A certificate shares public parts with the file of the CA key and with the invitation.
        private = {k: v for k, v in self.t.secrets.items() if not re.match("CA key|invitation from", k)}
        for name, data in self.files().items():
            if name not in ("ca.key", "x.key", "keys", "two") and not name.endswith("-desk.key"):
                found = find_secrets(private if name.endswith(".crt") else self.t.secrets, data)
                self.t.equal(found[:2] + [x for x in more if x.encode() in data], [], f"{what}: secrets in {name}")

    def command(self, *args):
        """Without a terminal, for -settings, -list and -h."""
        return self.t.run(self.t.bok, "invite", *args, cwd=self.dir, input=b"", start_new_session=True)

    def window(self, *args, **options):
        return Window(self, *args, **options)


class Window(Terminal):
    """bok invite in a window. stdout and stderr go to files, which are searched for secrets later."""
    count = 0

    def __init__(self, office, *args, size=(100, 40), env=None, command=None):
        Window.count += 1
        self.office, self.ended, self.asked = office, False, False
        self.base = office.t.path(f"window{Window.count}")
        self.screen = Screen(*size if all(size) else (100, 40))
        super().__init__(office.t, ["sh", "-c", 'to=$1; shift; exec "$@" >"$to-stdout.out" 2>"$to-stderr.out"', "sh", self.base,
                                    *(command or [office.t.bok, "invite"]), *args], office.dir, env={"HOME": office.home, "TMPDIR": office.home, **(env or {})}, size=size)

    def read(self):
        text = super().read()
        self.screen.feed(text)
        return text

    def pump(self, condition, seconds=20):
        """Reads until a condition is true, the program has ended, or the time is over."""
        end = time.monotonic() + seconds
        while not condition() and not self.ended and time.monotonic() < end:
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    self.text += self.read()
                except OSError:
                    self.ended = True
        return condition()

    def question(self, needed=True):
        self.asked = self.pump(lambda: SIGN in self.text)
        if needed and not self.asked:
            raise Abort(f"no question: {self.text[-600:]!r} {self.err!r}")
        return self

    def yes(self):
        self.question().type("yes\n")
        return self

    def resize(self, columns, rows):
        self.screen.resize(columns, rows)
        termios.tcsetwinsize(self.fd, (rows, columns))

    @property
    def out(self):
        return self._file("stdout")

    @property
    def err(self):
        return self._file("stderr")

    def _file(self, name):
        try:
            with open(f"{self.base}-{name}.out", errors="replace") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    @property
    def plain(self):
        """The dialogue without the marks for pasted text."""
        return re.sub(r"\x1b\[\?2004[hl]", "", self.text.replace("\r", ""))

    def summary(self):
        """Pairs of name and value, continued lines joined."""
        out = []
        for line in self.plain.split(SIGN)[0].splitlines():
            if m := re.match(r"([A-Z][a-z]+|CA): +(.*)", line):
                out.append((m[1], m[2]))
            elif line.startswith(" " * 11) and out:
                out[-1] = (out[-1][0], f"{out[-1][1]} {line.strip()}")
        return out

    def values(self, name):
        return [v for n, v in self.summary() if n == name]

    def value(self, name):
        return next(iter(self.values(name)), None)

    def parts(self):
        return [part(f) for f in self.screen.frames]

    def frames(self, count, seconds=20):
        """Waits for that many more complete drawings."""
        count += len(self.screen.frames)
        return self.pump(lambda: len(self.screen.frames) >= count, seconds)

    def scan(self):
        """The text of the invitation, as a camera would get it, and its content."""
        self.t.need(self.frames(1), f"QR codes appear: {self.text[-300:]!r} {self.err!r}")
        total = int(enroll.PART.fullmatch(self.parts()[0])[3])
        self.t.need(self.frames(total, total * 0.5 + 10), f"{total} parts appear")
        c = Collector()
        text = next((x for p in self.parts() if (x := c.add(p))), None)
        self.t.need(text, "the parts are complete")
        o = open_invitation(keep_secret(self.t, text), True)
        self.t.secrets.update(forms("node key of the phone", o.hash))
        return text, o

    def finish(self, key="\r"):
        self.type(key)
        return self.end()


def part(frame):
    """Reads the drawing in the upper left corner: 45 columns, 23 lines, version 5, level L."""
    grid = frame.modules(45, 23)
    margin = [grid[y][x] for y in range(45) for x in range(45) if not (4 <= y < 41 and 4 <= x < 41)]
    level, text = qr.decode([row[4:41] for row in grid[4:41]])
    if any(margin) or level != "L":
        raise ValueError(f"margin of 4 modules: {not any(margin)}, level {level}")
    return text


def wait_for_all(windows):
    """Answers the question of each window with no, if there is one, and waits for the end."""
    for w in windows:
        w.question(needed=False)
    time.sleep(0.15)
    for w in windows:
        if w.asked:
            os.write(w.fd, b"no\n")
    for w in windows:
        w.code = w.end(8)
    return windows


def table(t, base, rows):
    """Runs of bok invite up to the question, at the same time and each in a directory of its own.
    A row contains a description, a function that changes the directory, arguments, and options."""
    windows = []
    for i, (what, change, args, options) in enumerate(rows):
        o = base.copy(f"{base.dir}-{i}")
        if change:
            change(o)
        before = o.files()
        windows.append(o.window(*args, **{"size": (160, 50), **options}))
        windows[-1].what, windows[-1].before = what, before
    return wait_for_all(windows)


def fails(t, w, error):
    t.check(w.code == 1 and not w.asked and re.search(rf"(?m)^bok: (?:{error})$", w.err),
            f"{w.what}: code {w.code}, expected {error!r}, got {w.err[-400:]!r}{' after the question' if w.asked else ''}")
    t.equal((w.office.files() == w.before, w.out), (True, ""), f"{w.what}: no file was written, and nothing to stdout")


# --- the program: what it asks and refuses ---

@test(secs=5, cost=2, namespace=False)
def summary(t):
    """Every line that is shown before the question, for new phones and for renewals"""
    program(t)
    office, now, second = Office(t), int(time.time()), Authority("old-net")

    def renew(o):
        o.sign("tablet", 7, True, groups=["phones", "x"], start=now - 50 * 86400, end=now + 86400)
        o.sign("tablet", 7, True, groups=["phones", "x"], start=now - 40 * 86400, end=now + 2 * 86400)
        o.sign("tablet", 9, True, start=now - 300 * 86400, end=now - 86400)
        o.sign("other", 8, True)

    def reached(*at):
        return lambda o: o.use(at=at)
    private, hint = "192.168.0.10:23817", "the lighthouses only have private addresses, the phone cannot connect from the Internet"
    new, again, flags, two, name, private_one, private_all, mixed, several = windows = table(t, office, [
        ("new phone", None, ["tablet"], {}), ("renewal", renew, ["tablet"], {}),
        ("flags behind the name", None, ["tablet", "-groups", "phones,x", "-duration", "48h", "-networks", "10.20.30.77/24,2001:db8:30::77/64"], {}),
        ("two CAs", lambda o: o.write("ca.crt", o.read("ca.crt") + second.cert.pem), ["tablet"], {}), ("name outside ASCII", None, ["Größe"], {}),
        ("private address", reached(private), ["tablet"], {}),
        ("link-local and loopback", reached("169.254.0.1:23817", "127.0.0.1:23817", "[fe80::1]:23817", "[fd00::1]:23817"), ["tablet"], {}),
        ("private and public", reached(private, "[2001:db8::10]:23817"), ["tablet"], {}),
        ("two lighthouses", lambda o: o.use(static_host_map={"10.20.30.1": ["203.0.113.10:23817"], "10.20.30.2": ["198.51.100.7:4000"]}, lighthouse={"hosts": ["10.20.30.1", "10.20.30.2"]}),
         ["tablet"], {})])
    for w in windows:
        t.check(w.asked and w.code == 1 and w.err == f"bok: {STOPPED}\n" and w.out == "", f"{w.what}: question, and nothing after no: {w.err!r}")
        t.check("Code of the network" not in w.text, f"{w.what}: no code of the network")
        t.equal(w.office.files(), w.before, f"{w.what}: no file was written")
        t.equal(f"Warning: {hint}" in " ".join(w.plain.split()), w in (private_one, private_all), f"{w.what}: warning about private addresses")
        t.check(not w.screen.alternate and not w.screen.unknown, f"{w.what}: sequences: {w.screen.unknown}")
    lines = new.plain.splitlines()
    t.need("Invitation for a new phone" in lines, f"first line: {lines}")
    at, valid = lines.index("Invitation for a new phone"), next((x for x in lines if x.startswith("Valid:")), "")
    t.equal(lines[at:at + 8], ["Invitation for a new phone", 'Name:      "tablet"', "Networks:  10.20.30.3/24", "Groups:    none", valid, f"Keys:      {office.key.fingerprint}",
                               'CA:        "example-net", signs', "Reached:   10.20.30.1 at 203.0.113.10:23817"], "summary of a new phone")
    t.check(any(valid == f"Valid:     {utc(now - 300 + i)} to {utc(now + 8760 * 3600 + i)}" for i in range(20)), f"validity: {valid!r}")
    first = "Invitation for a phone that already has a certificate"
    t.check(first in again.plain.splitlines() and "Invitation for a new phone" not in again.plain, "first line of a renewal")
    t.equal((again.value("Networks"), again.value("Groups")), ("10.20.30.7/24", '"phones", "x"'), "networks and groups of a renewal")
    current = [c for c in again.office.phones() if c.name == "tablet" and c.not_after > now]
    earlier = again.values("Earlier")
    c = max(current, key=lambda c: c.not_before)
    many = f"{len(current)} certificates are still valid, see bok invite -list. The latest: " if len(current) > 1 else ""
    t.need(len(current) > 1, "precondition: several certificates")
    t.equal(earlier, [f"{many}{c.fingerprint.hex()}, valid until {utc(c.not_after)}"], "number and latest one of the earlier certificates")
    t.equal((flags.value("Networks"), flags.value("Groups")), ("10.20.30.77/24, 2001:db8:30::77/64", '"phones", "x"'), "networks and groups from flags")
    t.check(flags.value("Valid").endswith(tuple(f"to {utc(now + 48 * 3600 + i)}" for i in range(20))), f"-duration: {flags.value('Valid')}")
    t.equal(two.values("CA"), ['"example-net", signs', f'"old-net", code {second.cert.code}, also trusted'], "one line for each CA")
    t.check('"Größe"' in name.plain and "\\u00f6" in name.plain, "a name outside ASCII is shown with its numbers too")
    t.equal(several.values("Reached"), ["10.20.30.1 at 203.0.113.10:23817", "10.20.30.2 at 198.51.100.7:4000"], "one line for each lighthouse")
    t.check(all(x in mixed.value("Reached") for x in (private, "[2001:db8::10]:23817")), f"all addresses of a lighthouse: {mixed.value('Reached')}")


@test(secs=4, cost=4, namespace=False)
def errors(t):
    """The errors of bok invite. Nothing is asked and no file written in any of these cases"""
    program(t)
    office, ok, rows = Office(t), ("tablet",), []

    def bad(what, error, args=ok, change=None, **options):
        rows.append((error, (what, change, args, options)))

    def file(name, text, mode=0o644):
        return lambda o: o.write(name, text, mode)

    def template(**changes):
        return lambda o: o.use(**changes)
    for name in INVALID_NAMES + [office.key.text]:
        bad(f"name {name[:10]!r}", "name: not allowed", (name,))
    for what, args in (("no name", ()), ("two names", ("tablet", "phone")), ("unknown flag", ("-nonsense", "tablet")), ("-settings with a name", ("-settings", "tablet")),
                       ("-settings with -networks", ("-settings", "-networks", "10.20.30.7/24")), ("-settings with -list", ("-settings", "-list")), ("-list with a name", ("-list", "tablet")),
                       ("-list with -config", ("-list", "-config", "x")), ("-config without -settings", ("-config", "x", "tablet"))):
        bad(what, ".+", args)
    # The settings.
    hint = re.escape("phone.yml: missing or empty, create it once with: sudo bok invite -settings > phone.yml")
    bad("no template", hint, change=lambda o: os.unlink(f"{o.dir}/phone.yml"))
    bad("empty template", hint, change=file("phone.yml", ""))
    bad("another template is missing", r"(?!.*phone\.yml).*other\.yml.*", (*ok, "-template", "other.yml"))
    for name in ("ca", "cert", "key"):
        bad(f"pki.{name}", rf"template: pki\.{name} must not be set, .+", change=template(pki={name: "/etc/bok/x"}))
    invited = keep_secret(t, invitation(node_key(t), office.ca, [office.key.secret], CONFIG))
    for what, text in (("network key", office.key.text), ("invitation", invited), ("part of an invitation", split_parts(invited, "1234")[1])):
        bad(f"{what} in the template", "template: contains a secret", change=file("phone.yml", office.template + f"# {text}\n"))
    bad("refused by bok_check", r"template: listen\.batch: must not be above 1024", change=template(listen={"batch": 5000}))
    bad("no section", "template: no bok section in config", change=file("phone.yml", "a: 1\n"))
    # The other files.
    for name, flag in (("ca.crt", "-ca-crt"), ("ca.key", "-ca-key"), ("keys", "-keys")):
        bad(f"no {name}", f".*{re.escape(name)}.*", change=lambda o, name=name: os.unlink(f"{o.dir}/{name}"))
        bad(f"{flag} is missing", ".*nowhere.*", (*ok, flag, "nowhere"))
    for name in ("ca.key", "keys"):
        bad(f"{name} open to all", r".*accessible to all users \(mode 0644\)", change=lambda o, name=name: os.chmod(f"{o.dir}/{name}", 0o644))
    old = Authority(start=1700000000, end=1700003600)
    bad("expired CA", "CA certificate: expired", change=lambda o: (o.write("ca.crt", old.cert.pem), o.write("ca.key", t.add_pem("old key", old.key_pem), 0o600)))
    # The certificate.
    bad("empty group", "groups: entry 2 is empty", (*ok, "-groups", "phones,,x"))
    bad("no prefix length", "networks: entry 2 is not an address with a prefix length", (*ok, "-networks", "10.20.30.7/24,10.20.30.8"))
    bad("duration beyond the CA", "duration: longer than the validity of the CA", (*ok, "-duration", "200000h"))
    for value in ("0s", "-1h"):
        bad(f"duration {value}", "duration: must be positive", (*ok, "-duration", value))
    bad("damaged certificate in phones", r".*phones/x\.crt.*", change=lambda o: (os.mkdir(f"{o.dir}/phones"), o.write("phones/x.crt", "hello\n")))
    # The file.
    bad("the file exists", r"x\.invite: already exists", (*ok, "-file", "x.invite"), file("x.invite", "x"))
    bad("its directory is missing", ".*none.*", (*ok, "-file", "none/x.invite"))
    # The window.
    for columns, lines in ((44, 24), (45, 23), (80, 20), (20, 5), (0, 0)):
        bad(f"window {columns} x {lines}", f"the window has {columns} x {lines} characters, the QR codes need 45 x 24", size=(columns, lines))
    for term in ("dumb", ""):
        bad(f"TERM {term!r}", "this terminal cannot show QR codes, use -file", env={"TERM": term})
    large = office.template + "# " + "x" * 6000 + "\n"
    bad("too large", "the invitation is too large for QR codes, use -file", change=file("phone.yml", large))
    for (error, _), w in zip(rows, table(t, office, [r for _, r in rows])):
        fails(t, w, error)
    # What the QR codes need does not concern a file.
    big = office.copy("big")
    big.write("phone.yml", large)
    for w in table(t, big, [(f"-file, {o}", None, ["tablet", "-file", "x.invite"], o) for o in ({"size": (20, 5)}, {"size": (0, 0)}, {"env": {"TERM": "dumb"}})]):
        t.check(w.asked, f"{w.what}: with a large template: {w.err!r}")
    for args in (("tablet",), ("tablet", "-file", "x.invite")):
        r = office.command(*args)
        t.check(r.returncode == 1 and "bok: invite needs a terminal\n" in r.err and r.out == "", f"without a terminal: {r.err!r}")
    r = office.command("-h")
    t.equal((r.returncode, r.err), (0, ""), "-h: exit code and stderr")
    for flag in ("-file", "-networks", "-groups", "-duration", "-template", "-ca-crt", "-ca-key", "-keys", "-settings", "-list", "-config"):
        t.check(flag in r.out, f"-h names {flag}")


@test(secs=24, cost=2, namespace=False)
def dialogue(t):
    """The question, pasted answers, signals, the passphrase of the CA key, and two runs at the same time"""
    program(t)
    office = Office(t)
    answers = {"empty": "\n", "no": "no\n", "y": "y\n", "more words": "yes please\n", "upper case": "YES\n", "marked as pasted": "\x1b[200~yes\x1b[201~\n",
               "pasted with a second line": "yes\nyes\n", "end of input": "\x04"}
    windows = {what: office.copy(f"answer {what}").window("tablet").question() for what in answers}
    time.sleep(0.15)
    for what, w in windows.items():
        os.write(w.fd, answers[what].encode())
    for what, w in windows.items():
        t.equal(w.end(), 1, f"answer {what}: exit code")
        t.check(f"bok: {STOPPED}\n" in w.err and w.out == "" and not w.screen.frames, f"answer {what}: {w.err!r}")
        t.equal(w.office.phones(), [], f"answer {what}: no certificate")
    windows = {s: office.copy(f"signal {s.name}").window("tablet").question() for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)}
    for number, w in windows.items():
        os.kill(w.pid, number)
        t.equal((w.end(), w.office.phones(), w.out), (1, [], ""), f"{number.name} at the question")
        t.check("goroutine" not in w.err, f"{number.name}: no crash")
    # A corrected answer. The certificate exists as soon as the codes are visible, and the lock is free.
    first = office.window("tablet").question()
    other = office.window("other")
    other.pump(lambda: other.ended)
    t.check(other.end() == 1 and "bok: another bok invite is running\n" in other.err, f"a second run in the same directory: {other.err!r}")
    first.type("yex\x7fs\n")
    _, o = first.scan()
    t.equal([c.raw for c in office.phones()], [o.cert.raw], "the certificate is stored before the end of the display")
    other = office.window("other").question()
    t.equal(other.value("Networks"), "10.20.30.4/24", "a second run during the display knows the new address")
    other.finish("no\n")
    t.equal(first.finish(), 0, "end of the first one")
    # The key is compared with the certificate behind the question, as in step 7 of section 13.7.
    wrong = office.copy("wrong key")
    wrong.write("ca.key", t.add_pem("another CA key", Authority().key_pem), 0o600)
    before = wrong.phones()
    w = wrong.window("tablet").yes()
    t.check(w.end() == 1 and "bok: CA key: does not belong to the first CA certificate\n" in w.err, f"key of another CA: {w.err!r}")
    t.equal(([c.raw for c in wrong.phones()], w.out), ([c.raw for c in before], ""), "key of another CA: nothing was signed")
    # A CA key with a passphrase.
    locked = Desk(t, "locked", "example-net", "-encrypt", "-argon-memory", "65536", "-argon-iterations", "1", env={"NEBULA_CA_PASSPHRASE": "correct horse"})
    for typed, code in ((["a", "b", "c"], 1), (["wrong", "correct horse"], 0)):
        term = Terminal(t, [t.bok, "invite", "-file", "x.invite", "-networks", "10.20.30.7/24", "tablet"], locked.dir, size=(100, 40))
        term.until(SIGN)
        t.check(not locked.exists("x.invite"), "nothing is written before the answer")
        term.type("yes\n")
        for a in typed:
            term.until(PASSPHRASE)
            term.type(a + "\n")
        t.equal(term.end(), code, f"passphrases {typed}: exit code, {term.text[-300:]!r}")
        t.equal((locked.exists("x.invite"), len(os.listdir(f"{locked.dir}/phones"))), (not code, 1 - code), f"passphrases {typed}: files")
        t.check("correct horse" not in term.text, "the passphrase is not shown")
        t.check(not code or "CA key: wrong passphrase or damaged file" in term.text, "the message after three passphrases")


# --- the program: the encrypted file ---

@test(secs=8, namespace=False, library=True)
def file(t):
    """-file: an encrypted file, its password only on the terminal, the content of certificate and invitation"""
    program(t)
    host, office, now = library(t), Office(t), time.time()
    second, other, seen = Authority("old-net"), wire.Key(), []

    def run(name, *args):
        w = office.window("tablet", "-file", name, *args, size=(160, 50)).yes()
        t.need(w.end() == 0, f"{name}: {w.text[-400:]!r} {w.err!r}")
        password = re.search(rf"(?m)^Password:    ({CHECK})$", w.plain)
        t.need(password, f"the terminal shows the password: {w.plain[-300:]!r}")
        t.check("Read the password to the user by telephone or in person, never send it in a message." in w.plain.splitlines(), "and what to do with it")
        text = office.read(name)
        o = open_invitation(text, False, password[1])
        t.secrets.update(forms("node key of the phone", o.hash))
        path = f"phones/{o.cert.fingerprint.hex()}.crt"
        t.equal(w.out, f"Certificate: {path}\nInvitation:  {name}, {len(text.strip())} characters\n", "stdout")
        t.equal([stat.S_IMODE(os.stat(f"{office.dir}/{x}").st_mode) for x in (path, name, "phones")], [0o600, 0o600, 0o700], "modes of certificate, file and directory")
        t.equal(enroll.from_pem(office.read(path))[0][1], o.cert.raw, "the certificate in its own file")
        for form in (password[1], password[1].replace("-", "")):
            t.check(form not in w.out + w.err, "the password is neither in stdout nor in stderr")
            office.keeps_quiet(name, form)
        t.check(not w.screen.unknown and not any(c in w.text for c in HALF_BLOCKS), "no QR code")
        seen.extend((password[1], enroll.from_text("bokinv", text)[1:17], o.hash))
        r = opened(host, text, 0, password[1].lower().replace("-", " "), office.ca.cert.pem)
        t.need((r.get("known"), r.get("config"), r.get("network")) == (True, o.config, "example-net"), f"the library opens it: {str(r)[:200]}")
        t.equal(sorted(host.check(r["config"], r["keys"], json.dumps(r["pki"])).get("networks", [])), sorted(o.cert.networks), "bok_check accepts the result")
        refused(host, "without a password", "password_needed", text, 0)
        refused(host, "wrong password", "password_wrong", text, 1, new_password())
        return w, o
    w, o = run("tablet.invite")
    c = o.cert
    t.equal((c.name, c.networks, c.groups, c.is_ca, c.unsafe, c.version, c.curve), ("tablet", ["10.20.30.3/24"], [], False, [], 2, 0), "certificate")
    t.check(abs(c.not_before - now + 300) < 20 and abs(c.not_after - now - 8760 * 3600) < 20, f"valid from {c.not_before - now:.0f} s to {(c.not_after - now) / 3600:.1f} h")
    t.equal(w.value("Valid"), f"{utc(c.not_before)} to {utc(c.not_after)}", "the summary shows the validity that is signed")
    t.equal(([x.raw for x in o.cas], o.keys, o.config), ([office.ca.cert.raw], [office.key.secret], office.template), "CA, network key and unchanged template")
    t.check(abs(o.created - now) < 20, "time of creation")
    # All flags.
    office.write("both.crt", office.read("ca.crt") + second.cert.pem)
    office.write("two", t.add_key(other).text + "\n# old\n" + office.key.text + "\n", 0o600)
    office.write("other.yml", "# other\n" + office.template)
    office.write("x.key", office.read("ca.key"), 0o600)
    os.mkdir(f"{office.dir}/sub")
    _, o = run("sub/x.invite", "-ca-crt", "both.crt", "-ca-key", "x.key", "-keys", "two", "-template", "other.yml", "-networks", "10.20.30.77/24,2001:db8:30::77/64", "-groups", "phones,x",
               "-duration", "48h")
    t.equal(([x.raw for x in o.cas], o.keys, o.config), ([office.ca.cert.raw, second.cert.raw], [other.secret, office.key.secret], office.read("other.yml")), "CAs, keys and template")
    t.equal((sorted(o.cert.networks), o.cert.groups), (["10.20.30.77/24", "2001:db8:30::77/64"], ["phones", "x"]), "networks and groups")
    t.check(abs(o.cert.not_after - time.time() - 48 * 3600) < 20, "duration")
    run("again.invite")
    t.equal((len(set(seen)), len(office.phones())), (9, 3), "password, salt and node key are new each time, every certificate is kept")


# --- the program: the QR codes ---

def ends_clean(t, w, what, before):
    """The codes were overwritten before the screen was cleared or left, and nothing remains."""
    s = w.screen
    t.equal((s.alternate, s.cursor, s.unknown), (False, True, set()), f"{what}: normal screen, cursor, unknown sequences")
    t.check(s.exposed[before:] and not any(s.exposed[before:]), f"{what}: only spaces when the screen was cleared and left: {s.exposed[before:]}")
    left = s.scrolled[False] + s.scrolled[True] + s.lines + ["".join(c[0] for c in row) for row in s.other]
    t.check(not any(c in x for x in left for c in HALF_BLOCKS), f"{what}: no codes on any screen or in the scrollback")


@test(secs=20, cost=2, library=True, namespace=False)
def display(t):
    """The QR codes: parts, order, size, time, colours, the end by a key, and nothing left behind"""
    program(t)
    host, office, idents = library(t), Office(t), []
    for i, (size, key) in enumerate((((45, 24), "\r"), ((120, 50), "q"))):
        w = office.window(f"tablet {i}", size=size).yes()
        text, o = w.scan()
        # Other keys are ignored. The arrows and Escape begin like the marks of pasted text.
        for other in ("x", " ", "5", "\x7f", "\x1b[A", "\t", "\x1b[200~", "y"):
            os.write(w.fd, other.encode())
            t.check(w.frames(1, 3), f"{other!r} does not end the display")
        t.need(w.frames(12), "it goes on")
        texts, frames = w.parts(), w.screen.frames
        parts = [enroll.PART.fullmatch(p) for p in texts]
        t.need(all(parts), f"form of the parts: {[p[:20] for p in texts]}")
        total = int(parts[0][3])
        t.equal({(m[1], m[3]) for m in parts}, {(parts[0][1], str(total))}, "one ID and one count")
        t.equal([int(m[2]) for m in parts], [k % total + 1 for k in range(len(parts))], "order, and from the beginning after the last one")
        t.equal([len(m[4]) for m in parts[:total]], [84] * (total - 1) + [(len(text) - 1) % 84 + 1], "84 characters in each part but the last")
        idents.append(parts[0][1])
        pause = statistics.median(b.time - a.time for a, b in zip(frames, frames[1:]))
        t.note(**{f"pause{i}": round(pause, 3), f"parts{i}": total})
        t.check(0.15 < pause < 0.3, f"200 ms for each part, measured {pause:.3f} s")
        t.equal({f.lines[23].rstrip() for f in frames}, {SCAN}, "line 24")
        rest = {line[45:].strip() for f in frames for line in f.lines[:23]} | {x.strip() for f in frames for x in f.lines[24:]}
        t.equal((rest | {""}, w.screen.scrolled[True]), ({""}, []), "nothing beside and below it, and nothing scrolls")
        t.check(w.screen.alternate and not w.screen.cursor, "alternate screen without a cursor")
        result = f"Certificate: phones/{o.cert.fingerprint.hex()}.crt\n{SEEN}\n"
        t.equal(w.out, result, "the result is there before the display ends, and nothing else")
        before = len(w.screen.exposed)
        t.equal(w.finish(key), 0, f"end with {key!r}: exit code, {w.err!r}")
        ends_clean(t, w, f"end with {key!r}", before)
        t.equal((w.out, w.err), (result, ""), "stdout and stderr")
        t.check("bokinv1" not in w.text and "bokpart1" not in w.text, "the invitation is not written as text")
        t.equal((o.cert.name, o.cert.networks, o.keys, o.config), (f"tablet {i}", [f"10.20.30.{3 + i}/24"], [office.key.secret], office.template), "content")
        r = opened(host, text, 1, None, office.ca.cert.pem)
        t.equal((r.get("known"), r.get("config")), (True, office.template), f"the library opens it: {str(r)[:200]}")
        refused(host, "the same text from a file", "not_encrypted", text, 0)
        office.keeps_quiet("after the display")
    t.check(idents[0] != idents[1], f"a new ID for each display: {idents}")


# Runs a program in the foreground, and on SIGUSR1 takes the terminal away from it as a shell does.
SHELL = """
import os, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
pid = os.fork()
if pid == 0:
    os.setpgid(0, 0)
    os.tcsetpgrp(0, os.getpid())
    signal.signal(signal.SIGTTOU, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGUSR1])
    os.execvp(sys.argv[1], sys.argv[1:])
signal.sigwait([signal.SIGUSR1])
os.tcsetpgrp(0, os.getpgrp())
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255)
"""


@test(secs=18, cost=2)
def display_ends(t):
    """The display ends by signals, in the background and by SIGKILL: no codes and no secret stay behind"""
    program(t)
    office = Office(t)
    ways = [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, "Ctrl-C", "background", signal.SIGKILL]
    windows = [(way, office.copy(f"end{i}").window("tablet", command=[sys.executable, "-c", SHELL, t.bok, "invite"] if way == "background" else None)) for i, way in enumerate(ways)]
    for _, w in windows:
        w.question()
    time.sleep(0.15)
    for _, w in windows:
        os.write(w.fd, b"yes\n")
    for way, w in windows:
        what = way if isinstance(way, str) else way.name
        text, o = w.scan()
        before = len(w.screen.exposed)
        if way == "Ctrl-C":
            os.write(w.fd, b"\x03")
        else:
            os.kill(w.pid, signal.SIGUSR1 if way == "background" else way)
        code = w.end(10)
        t.equal(code, -9 if way == signal.SIGKILL else 1, f"{what}: exit code")
        if way != signal.SIGKILL:
            ends_clean(t, w, what, before)
            t.check("goroutine" not in w.err, f"{what}: no crash")
        t.equal([c.raw for c in w.office.phones()], [o.cert.raw], f"{what}: the certificate is stored")
        t.equal(w.out, f"Certificate: phones/{o.cert.fingerprint.hex()}.crt\n{SEEN}\n", f"{what}: certificate and advice on stdout")
        t.check(not re.search("bokinv1|bokpart1", w.text + w.out + w.err), f"{what}: no invitation as text")
        w.office.keeps_quiet(what, text[8:60])
        if way == signal.SIGKILL:
            t.check(w.screen.blocks, "precondition: codes that nobody erases are noticed")
            again = w.office.window("tablet", size=(160, 50)).question()
            t.equal((again.value("Networks"), len(again.values("Earlier"))), ("10.20.30.3/24", 1), "the next run finds no lock, and the certificate")
            again.finish("no\n")


@test(secs=18)
def window_size(t):
    """A window that becomes too small: the codes disappear, and return with the space"""
    program(t)
    office = Office(t)
    w = office.window("tablet").yes()
    text, _ = w.scan()

    def shows_text():
        return SMALL in "\n".join(w.screen.lines) and not w.screen.blocks
    for small, large in (((40, 40), (100, 40)), ((100, 23), (45, 24)), ((44, 23), (60, 30))):
        w.resize(*small)
        t.check(w.pump(shows_text, 5), f"{small}: the codes are replaced by the text: {w.screen.lines[:4]}")
        count = len(w.screen.frames)
        w.pump(lambda: False, 1)
        t.check(len(w.screen.frames) == count and shows_text(), f"{small}: and stay away")
        w.resize(*large)
        w.pump(lambda: SCAN in w.screen.lines[23], 5)
        w.screen.frames.clear()
        t.check(w.scan()[0] == text, f"{large}: the same invitation appears again")
    w.resize(40, 10)
    t.check(w.pump(shows_text, 5), "too small once more")
    # A drawing that was on its way when the window shrank scrolls. The program cannot know that.
    w.screen.scrolled[True].clear()
    before = len(w.screen.exposed)
    t.equal(w.finish(), 0, "Enter ends it then as well")
    ends_clean(t, w, "end in a small window", before)
    t.equal(len(office.phones()), 1, "one certificate for all of this")


@test(secs=17, namespace=False)
def parts_limit(t):
    """64 parts are shown, one byte more is refused"""
    program(t)
    office = Office(t)
    office.write("phone.yml", office.template + "# \n")
    w = office.copy("measure").window("tablet", "-file", "x.invite").yes()
    t.need(w.end() == 0, f"-file: {w.err!r}")
    # The encrypted form has 32 bytes more. 4026 bytes are 5368 characters, with the prefix 64 * 84.
    size, windows = len(enroll.from_text("bokinv", w.office.read("x.invite"))) - 32, []
    for n in (4026, 4027):
        o = office.copy(f"size{n}")
        o.write("phone.yml", office.template + "# " + "x" * (n - size) + "\n")
        windows.append(o.window("tablet"))
    fits, large = windows
    fits.yes()
    text, o = fits.scan()
    t.equal((len(text), fits.parts()[0].split(":")[2]), (64 * 84, "1/64"), "size and count")
    t.equal(o.config, fits.office.read("phone.yml"), "configuration")
    t.equal(fits.finish(), 0, "exit code")
    large.pump(lambda: large.ended or SIGN in large.text)
    t.check(large.end(5) == 1 and "bok: the invitation is too large for QR codes, use -file\n" in large.err, f"one byte more: {large.err!r}")


@test(secs=6)
def written_files(t):
    """System calls: the program opens nothing for writing except the certificate, the encrypted file and the terminal"""
    program(t)
    office = Office(t)
    for args, more in ((["tablet"], []), (["tablet", "-file", "x.invite"], ["x.invite"])):
        trace, control = t.path(f"{len(more)}.trace"), t.write(f"{len(more)}.control", "{}")
        w = office.window(*args, command=[sys.executable, "-B", f"{LIB}/trace.py", trace, control, t.bok, "invite"]).yes()
        if not more:
            w.scan()
            w.type("\r")
        t.equal(w.end(), 0, f"exit code, {w.err!r}")
        with open(trace) as f:
            calls = [json.loads(x) for x in f]
        opened_files = {os.path.basename(c["path"]): c["args"][2] for c in calls if c["name"] == "openat"}
        t.check("ca.key" in opened_files and "keys" in opened_files, f"precondition: calls are recorded: {sorted(opened_files)}")
        writing = {k: v for k, v in opened_files.items() if v & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and k not in ("tty", "null")}
        certificates = [f for f in writing if re.fullmatch(r"[0-9a-f]{64}\.crt", f)]
        t.equal((sorted(set(writing) - set(certificates)), len(certificates)), (more, 1), "files opened for writing")
        t.check(all(v & os.O_EXCL for v in writing.values()), f"each with O_EXCL: {writing}")
        t.equal([c["name"] for c in calls if c["name"] in ("open", "creat", "openat2", "rename", "socket", "connect", "execve") and c.get("path") != t.bok], [], "no other way to pass something on")


# --- the program: addresses, renewal, list ---

def judge(t, rows, office):
    """Compares the networks in the summary, or the error, with what each row expects."""
    windows = table(t, office, [r for _, r in rows])
    for (want, _), w in zip(rows, windows):
        if re.match(r"[\d:.a-f]+/\d", want):
            t.check(w.asked and w.value("Networks") == want, f"{w.what}: expected {want}, got {w.value('Networks')} {w.err!r}")
        else:
            fails(t, w, want)
    return windows


@test(secs=3, cost=4, namespace=False)
def addresses(t):
    """The address of a new phone: next one, end of the network, small networks, IPv6, what counts as in use"""
    program(t)
    now, old, second = int(time.time()), Authority("example-net", start=int(time.time()) - 500 * 86400), Authority("second-net")
    unknown, full = r"networks: cannot be determined, use -networks", r"networks: no free address, use -networks"
    v6, rows, expired = "2001:db8:30::", [], {"start": now - 90 * 86400, "end": now - 86400}

    def row(what, want, nodes=(1, 2), phones=(), args=(), first="10.20.30.1", change=None, **template):
        """nodes and phones contain numbers, lists of networks, or a pair of one of them and options."""
        def prepare(o):
            o.use(first, **template)
            for phone, entries in ((False, nodes), (True, phones)):
                for i, e in enumerate(entries):
                    networks, options = e if isinstance(e, tuple) else (e, {})
                    o.sign(f"{'phone' if phone else 'node'} {i}", networks, phone, **options)
            if change:
                change(o)
        rows.append((want, (what, prepare, ["tablet", *args], {})))
    row("first phone", "10.20.30.3/24")
    row("next phone", "10.20.30.8/24", phones=[7])
    row("a gap stays free", "10.20.30.10/24", phones=[9])
    row("numbers, not texts", "10.20.30.11/24", phones=[9, 10])
    row("a node is higher", "10.20.30.21/24", nodes=[1, 20], phones=[5])
    row("expired", "10.20.30.31/24", phones=[(30, expired)])
    row("another CA in phones", "10.20.30.41/24", phones=[5, (40, {"ca": old})])
    row("another CA in the current directory", "10.20.30.46/24", nodes=[1, (45, {"ca": old})])
    row("phones of an earlier CA only", "10.20.30.10/24", phones=[(9, {"ca": old})])
    at = {"10.20.30.1": ["203.0.113.10:23817"]}
    row("static_host_map", "10.20.30.51/24", static_host_map={**at, "10.20.30.50": ["203.0.113.50:23817"]})
    row("lighthouse.hosts", "10.20.30.61/24", static_host_map={**at, "10.20.30.60": ["203.0.113.60:23817"]}, lighthouse={"hosts": ["10.20.30.1", "10.20.30.60"]})
    row("relay.relays", "10.20.30.71/24", relay={"relays": ["10.20.30.70"]})
    row("last address", "10.20.30.254/24", phones=[253])
    row("behind the last address", "10.20.30.3/24", phones=[254])
    row("lowest free address", "10.20.30.4/24", phones=[3, 5, 254])
    row("network of 4, full", full, nodes=[["10.20.30.1/30"], ["10.20.30.2/30"]])
    row("network of 8, one left", "10.20.30.6/29", nodes=[[f"10.20.30.{i}/29"] for i in range(1, 6)])
    row("network of 8, full", full, nodes=[[f"10.20.30.{i}/29"] for i in range(1, 7)])
    row("network of 2", "10.20.30.0/31", nodes=[["10.20.30.1/31"]])
    row("network of 2, full", full, nodes=[["10.20.30.0/31"], ["10.20.30.1/31"]])
    row("network of 1", full, nodes=[["10.20.30.1/32"]])
    row("both versions of IP", f"10.20.30.6/24, {v6}9/64", nodes=[["10.20.30.1/24", v6 + "1/64"], ["10.20.30.5/24", v6 + "8/64"]])
    row("IPv6, last address", v6 + "3/126", nodes=[[v6 + "1/126"], [v6 + "2/126"]], first=v6 + "1")
    row("IPv6, behind the last address", v6 + "2/126", nodes=[[v6 + "1/126"], [v6 + "3/126"]], first=v6 + "1")
    row("IPv6, full", full, nodes=[[f"{v6}{i}/126"] for i in (1, 2, 3)], first=v6 + "1")
    row("different networks of the nodes", unknown, nodes=[1, ["10.20.30.2/25"]])
    row("one node has a second network", unknown, nodes=[1, ["10.20.30.2/24", v6 + "2/64"]])
    row("different networks of the phones", unknown, phones=[5, ["10.20.30.6/24", v6 + "6/64"]])
    row("the phones decide", "10.20.30.6/24", nodes=[["10.20.30.1/24", v6 + "1/64"]], phones=[5])
    row("no certificate", unknown, nodes=[])
    row("only of another CA", unknown, nodes=[(1, {"ca": old})])
    row("the second CA of -ca-crt counts as well", "10.20.30.33/24", nodes=[(32, {"ca": second})], change=lambda o: o.write("ca.crt", o.read("ca.crt") + second.cert.pem))
    row("certificates of CAs do not count", "10.20.30.3/24", change=lambda o: o.write("other-ca.crt", old.issue("x", old.public, networks=["10.20.30.99/24"], ca=True).pem))
    row("files that are no certificates", "10.20.30.3/24", change=lambda o: (o.write("x.crt", "hello\n"), o.write("empty.crt", ""), o.sign("x", 99, file="x.pem")))
    if os.geteuid():
        row("a file that must not be read", r".*locked\.crt.*", change=lambda o: os.chmod(o.write("locked.crt", "x"), 0))
        row("the same in phones", r".*locked\.crt.*", phones=[5], change=lambda o: os.chmod(o.write("phones/locked.crt", "x"), 0))
    row("name of a node", r'name: "tablet" already has a certificate in own\.crt, move it to phones to renew it', change=lambda o: o.sign("tablet", 9, file="own.crt"))
    # -networks
    row("free address", "10.20.30.77/24", args=["-networks", "10.20.30.77/24"], phones=[5])
    row("instead of different networks", "10.20.30.77/24", args=["-networks", "10.20.30.77/24"], nodes=[1, ["10.20.30.2/25"]])
    row("without any certificate", "10.20.30.77/24", args=["-networks", "10.20.30.77/24"], nodes=[])
    for what, number, options in (("node", 2, {}), ("lighthouse of the template", 1, {"nodes": [2]}), ("phone", 5, {"phones": [5]}), ("expired", 30, {"phones": [(30, expired)]}),
                                  ("another CA", 40, {"phones": [(40, {"ca": old})]}), ("relay", 70, {"relay": {"relays": ["10.20.30.70"]}})):
        row(f"in use, {what}", rf"networks: 10\.20\.30\.{number} is already in use", args=["-networks", f"10.20.30.{number}/24"], **options)
    row("second address in use", rf"networks: {v6}2 is already in use", args=["-networks", f"10.20.30.77/24,{v6}2/64"], nodes=[["10.20.30.1/24", v6 + "1/64"], ["10.20.30.2/24", v6 + "2/64"]])
    judge(t, rows, Office(t, nodes=False))


@test(secs=6, cost=2, namespace=False)
def renewal(t):
    """A name that has a certificate keeps address and groups, those of the latest one"""
    program(t)
    now, day, old, rows, wanted = int(time.time()), 86400, Authority("example-net", start=int(time.time()) - 500 * 86400), [], []

    def row(what, want, groups, *certs, args=(), change=None):
        """Each of certs: end of the address, days since the beginning, groups, days until the end, CA."""
        def prepare(o):
            for number, age, names, *more in certs:
                days, ca = (*more, *(30, None)[len(more):])
                o.sign("tablet", number, True, ca, start=now - age * day, end=now + days * day, groups=names)
            o.sign("other", 50, True)
            if change:
                change(o)
        rows.append((want, (what, prepare, ["tablet", *args], {})))
        wanted.append(groups)
    several = r'name: "tablet" has several certificates, use -networks and -groups'
    foreign = r'name: "tablet" has a certificate of another CA, use -networks and -groups'
    row("one certificate", "10.20.30.7/24", '"phones", "x"', (7, 5, ["phones", "x"]))
    row("the later one", "10.20.30.8/24", '"b"', (7, 5, ["a"]), (8, 4, ["b"]))
    row("the later one is not the last to expire", "10.20.30.8/24", '"b"', (7, 5, ["a"], 60), (8, 4, ["b"], 10))
    row("the later one has expired", "10.20.30.8/24", '"b"', (7, 5, ["a"]), (8, 4, ["b"], -1))
    row("all have expired", "10.20.30.7/24", '"a"', (7, 5, ["a"], -1))
    row("same beginning, same content", "10.20.30.7/24", '"a"', (7, 5, ["a"]), (7, 5, ["a"], 60))
    row("same beginning, other address", several, None, (7, 5, ["a"]), (8, 5, ["a"]))
    row("same beginning, other groups", several, None, (7, 5, ["a"]), (7, 5, ["b"]))
    row("the same with both flags", "10.20.30.7/24", '"b"', (7, 5, ["a"]), (8, 5, ["b"]), args=["-networks", "10.20.30.7/24", "-groups", "b"])
    row("an earlier pair does not matter", "10.20.30.9/24", '"c"', (7, 5, ["a"]), (8, 5, ["b"]), (9, 4, ["c"]))
    row("no groups any more", "10.20.30.7/24", "none", (7, 5, ["a"]), args=["-groups", ""])
    row("other groups", "10.20.30.7/24", '"b"', (7, 5, ["a"]), args=["-groups", "b"])
    row("own address with -networks", "10.20.30.7/24", '"a"', (7, 5, ["a"]), args=["-networks", "10.20.30.7/24"])
    row("address of an earlier certificate of this name", "10.20.30.7/24", '"b"', (7, 5, ["a"]), (8, 4, ["b"]), args=["-networks", "10.20.30.7/24"])
    row("other address", "10.20.30.60/24", '"a"', (7, 5, ["a"]), args=["-networks", "10.20.30.60/24"])
    row("address of another phone", r"networks: 10\.20\.30\.50 is already in use", None, (7, 5, ["a"]), args=["-networks", "10.20.30.50/24"])
    row("also in the current directory", "10.20.30.7/24", '"a"', (7, 5, ["a"]), change=lambda o: o.sign("tablet", 9))
    row("only of an earlier CA", foreign, None, (61, 5, ["a"], 30, old))
    row("only of an earlier CA, with both flags", "10.20.30.61/24", '"a"', (61, 5, ["a"], 30, old), args=["-networks", "10.20.30.61/24", "-groups", "a"])
    row("of both CAs, that of the earlier one is later", "10.20.30.7/24", '"b"', (7, 5, ["b"]), (61, 2, ["a"], 30, old))
    row("the earlier CA is still in -ca-crt", "10.20.30.61/24", '"a"', (61, 5, ["a"], 30, old), change=lambda o: o.write("ca.crt", o.read("ca.crt") + old.cert.pem))
    for w, groups in zip(judge(t, rows, Office(t)), wanted):
        t.equal(w.value("Groups"), groups, f"{w.what}: groups")
        if w.asked and "with both flags" not in w.what:
            t.check("Invitation for a phone that already has a certificate" in w.plain.splitlines(), f"{w.what}: the first line")


def quoted(name):
    """As strconv.QuoteToASCII, for the characters used here."""
    def one(c):
        n = ord(c)
        return {'"': '\\"', "\\": "\\\\"}.get(c) or (c if " " <= c <= "~" else f"\\x{n:02x}" if n < 128 else f"\\u{n:04x}" if n < 65536 else f"\\U{n:08x}")
    return '"' + "".join(map(one, name)) + '"'


@test(secs=2, namespace=False)
def certificate_list(t):
    """bok invite -list: one line for each certificate, sorted by name and end, names in ASCII"""
    program(t)
    office, now, old = Office(t), int(time.time()), Authority("old-net")
    r = office.command("-list")
    t.check(r.returncode == 1 and r.err == "bok: phones: no such file or directory\n" and not r.out, f"without the directory: {r.err!r}")
    t.check(not office.exists("phones"), "it is not created")
    certs = [office.sign(name, networks, True, start=now - 90 * 86400, end=now + days * 86400) for name, networks, days in (
        ("tablet", 7, 30), ("tablet", 7, 5), ("tablet", 7, -5), ("phone", ["10.20.30.8/24", "2001:db8:30::8/64"], 9), ("Größe", 9, 9), ("電話 \U0001F600", 10, 9), ('a "b" \\', 11, 9),
        ("a\x1b[2Jb", 12, 9), ("c\u202ed", 13, 9))]
    certs.append(office.sign("other", 14, True, ca=old))
    r = office.command("-list")
    t.equal((r.returncode, r.err), (0, ""), "exit code and stderr")
    want = [f"{quoted(c.name)}  {', '.join(c.networks)}  until {utc(c.not_after)}  {c.fingerprint.hex()}" for c in sorted(certs, key=lambda c: (c.name.encode(), c.not_after))]
    t.equal(r.out.splitlines(), want, "lines")


# --- the program: settings ---

def rule(proto):
    return [{"port": "any", "proto": proto, "host": "any"}]


# What each derived configuration contains besides its addresses.
ALWAYS = {"bok": {}, "punchy": {"punch": True, "respond": True}, "firewall": {"outbound": rule("any"), "inbound": rule("icmp")}}


@test(secs=6, cost=2, namespace=False)
def settings(t):
    """bok invite -settings: every option of the table, from the examples for lighthouse, relay and node, and with IPv6"""
    program(t)
    office, results, count = Office(t, nodes=False), [], 0

    def derive(config, networks=None, path=None):
        """networks are those of the certificate of the node. Without them, there is no such file."""
        nonlocal count
        count += 1
        folder, text = f"node{count}", config if isinstance(config, str) else json.dumps(config)
        os.mkdir(f"{office.dir}/{folder}")
        if networks:
            office.sign("node", networks, file=f"{folder}/node.crt")
            text = re.sub(r"/etc/bok/(lighthouse|relay)\.crt", f"{office.dir}/{folder}/node.crt", text)
        office.write(f"{folder}/config.yml", text)
        return office.command("-settings", "-config", path or f"{folder}/config.yml")

    def good(what, config, networks=None, **want):
        r = derive(config, networks)
        t.need(r.returncode == 0 and r.err == "", f"{what}: code {r.returncode}, {r.err!r}")
        got = simple_yaml.load(r.out)
        for x in got.get("firewall", {}).get("inbound", []):
            x.setdefault("port", "any")  # it has no meaning for ICMP
        t.equal(got, {**ALWAYS, **want}, what)
        results.append((what, r.out, len(networks or "x")))

    def bad(what, error, config, networks=None, **options):
        r = derive(config, networks, **options)
        t.check(r.returncode == 1 and r.out == "" and re.search(f"(?m)^bok: {error}$", r.err), f"{what}: code {r.returncode}, {r.err!r}")
    examples = {}
    for name in ("node", "lighthouse", "relay"):
        with open(f"{t.root}/doc/examples/{name}.yml") as f:
            examples[name] = f.read()
    node, lighthouse, relay = (simple_yaml.load(x) for x in examples.values())
    at, one, relays = {"10.20.30.1": ["203.0.113.10:23817"]}, {"hosts": ["10.20.30.1"]}, {"relays": ["10.20.30.5"]}
    # None of the files in /etc/bok exists here, as with a copy from another computer.
    good("example of a node", examples["node"], None, static_host_map=at, lighthouse=one, relay=relays)
    good("example of a lighthouse", examples["lighthouse"], ["10.20.30.1/24"], static_host_map=at, lighthouse=one)
    with_relay = {**at, "10.20.30.5": ["198.51.100.20:23817"]}
    good("example of a relay", examples["relay"], ["10.20.30.5/24"], static_host_map=with_relay, lighthouse=one, relay=relays)
    # Options of the table, and others that must not appear.
    limits = {"max_datagram": 1300, "padding_max": 100, "junk": {"count_min": 1, "count_max": 3}}
    full = {**node, "static_host_map": {**with_relay, "10.20.30.77": ["198.51.100.77:23817"]}, "static_map": {"network": "ip4", "cadence": "60s"}, "logging": {"level": "debug"},
            "sshd": {"enabled": False}, "routines": 2, "listen": {"host": "0.0.0.0", "port": 4000, "batch": 64}, "bok": {"key_file": "/etc/bok/keys", **limits}, "cipher": "chachapoly",
            "tun": {"dev": "bok0", "mtu": 1200, "unsafe_routes": [{"route": "192.0.2.0/24", "via": "10.20.30.1"}]}, "pki": {**node["pki"], "blocklist": ["ab" * 32]}}
    good("all options", full, None, static_host_map=with_relay, lighthouse=one, relay=relays, tun={"mtu": 1200}, cipher="chachapoly", pki={"blocklist": ["ab" * 32]}, bok=limits)
    named, only4 = {"10.20.30.1": ["vpn.example.com:23817"]}, {"network": "ip4"}
    good("a host name", {**node, "static_host_map": named, "static_map": only4}, None, static_host_map=named, lighthouse=one, relay=relays, static_map=only4)
    good("a host name of another node", {**node, "static_host_map": {**at, "10.20.30.77": ["vpn.example.com:23817"]}, "static_map": only4}, None, static_host_map=at, lighthouse=one, relay=relays)
    # IPv6 outside and inside.
    six = {"10.20.30.1": ["203.0.113.10:23817", "[2001:db8::10]:23817"]}
    good("IPv6 address of the lighthouse", put(node, "static_host_map", six), None, static_host_map=six, lighthouse=one, relay=relays, listen={"host": "::"})
    good("IPv6 address of another node", put(node, "static_host_map", {**at, "10.20.30.77": ["[2001:db8::10]:23817"]}), None, static_host_map=at, lighthouse=one, relay=relays)
    public, both = ["203.0.113.10", "198.51.100.9:4000", "2001:db8::10", "[2001:db8::11]:5000"], ["10.20.30.1", "2001:db8:30::1"]
    reached = ["203.0.113.10:23817", "198.51.100.9:4000", "[2001:db8::10]:23817", "[2001:db8::11]:5000"]
    good("lighthouse with all kinds of addresses", put(lighthouse, "bok.public_addrs", public), ["10.20.30.1/24", "2001:db8:30::1/64"], static_host_map={x: reached for x in both},
         lighthouse={"hosts": both}, listen={"host": "::"})
    good("lighthouse and relay in one", put(lighthouse, "relay.am_relay", True), ["10.20.30.1/24"], static_host_map=at, lighthouse=one, relay={"relays": ["10.20.30.1"]})
    good("relay without public_addrs", {**relay, "bok": {"key_file": "/etc/bok/keys"}}, ["10.20.30.5/24"], static_host_map=at, lighthouse=one, relay=relays)
    pem = office.ca.issue("node", x25519(os.urandom(32)), networks=["10.20.30.1/24"]).pem
    good("certificate as a text", put(lighthouse, "pki.cert", pem), None, static_host_map=at, lighthouse=one)
    # A directory with several files, as for bok -config.
    os.makedirs(f"{office.dir}/parts")
    for i, names in enumerate((("static_host_map", "bok"), ("lighthouse", "relay", "pki"))):
        office.write(f"parts/{i}.yml", json.dumps({k: node[k] for k in names}))
    r = office.command("-settings", "-config", "parts")
    t.check(r.returncode == 0 and simple_yaml.load(r.out)["static_host_map"] == at, f"a directory: {r.err!r}")
    # Errors.
    nothing = "settings: no lighthouse with an address in .+"
    bad("no lighthouse", nothing, {**node, "lighthouse": {}})
    bad("lighthouse without an address", nothing, {**node, "static_host_map": {"10.20.30.5": ["198.51.100.20:23817"]}})
    bad("lighthouse without public_addrs", r"settings: the node is a lighthouse without bok\.public_addrs", {**lighthouse, "bok": {"key_file": "/etc/bok/keys"}}, ["10.20.30.1/24"])
    bad("lighthouse without its certificate", ".+", lighthouse)
    bad("missing file", ".*none.*", node, path="none/config.yml")
    bad("unknown option", r".*bok\.x: unknown option", put(node, "bok.x", 1))
    # Every result is a template: bok invite accepts it and reaches the question.
    networks = ["10.20.30.99/24", "10.20.30.99/24,2001:db8:30::99/64"]
    for w in table(t, office, [(what, lambda o, text=text: o.write("phone.yml", text), ["tablet", "-networks", networks[n - 1]], {}) for what, text, n in results]):
        t.check(w.asked, f"{w.what}: accepted as a template: {w.err!r}")
        t.check((w.value("Reached") or "").startswith("10.20.30.1 at "), f"{w.what}: the lighthouse in the summary: {w.value('Reached')}")


# --- no secret in any output ---

@test(secs=5, cost=3)
def secrets(t):
    """Invitations and their parts in wrong places: hidden in every output of program and library"""
    host = library(t)
    program(t)
    checker, office, password = Checker(t), Office(t), new_password()

    def printed(text):
        checker.section(KEYED, checker.head + f"extra: {json.dumps(text)}\n")
        return checker.valid("configuration").out
    # The rule for parts, also for an ID that looks like the port of an address.
    for piece in ("bokpart1:7K3M:2/9:" + "aB3_" * 21, "bokpart1:1234:2/9:" + "aB3_" * 21, "bokpart1:1234", "bokpart1:1234:1/1:x"):
        for what, before, behind in (("alone", "", ""), ("in a sentence", "the part ", " is here"), ("before a quotation mark", "", "' is here"), ("before a backslash", "", "\\ is here")):
            out = printed(before + piece + behind)
            t.check("bokpart1:(hidden)" in out and piece not in out and "aB3" not in out, f"{piece[:20]}, {what}")
            t.check(behind in out or "is here" in out, f"{piece[:20]}, {what}: the text behind it stays")
    t.check("aB3" not in printed("bokinv1:" + "aB3_" * 30), "an invitation")
    invited = keep_secret(t, invitation(node_key(t), office.ca, [office.key.secret], CONFIG))
    locked = keep_secret(t, invitation(node_key(t), office.ca, [office.key.secret], CONFIG, password))
    for n, text in enumerate((invited, locked, split_parts(invited)[2], split_parts(invited, "1234")[3])):
        printed(text)
        for wrong in (f"bok: {{{{ {text} }}}}\n", f"bok: [{text}\n", KEYED + f"  junk: {text}\n", f"{text}\n", KEYED + f"  {text}: 1\n"):
            checker.section(wrong)
            t.equal(checker.run().returncode, 1, "a configuration with an invitation in a wrong place")
        for args in ([text], ["-config", text], ["invite", "-settings", "-config", text], ["invite", text, "x"], ["invite", "-list", text], ["enroll", text]):
            t.run(t.bok, *args, cwd=office.dir, input=b"", start_new_session=True)
        flags = ("-template", "-ca-crt", "-ca-key", "-keys")
        rows = [("name", None, [text], {}), *((flag, None, ["tablet", flag, text], {}) for flag in ("-networks", "-groups", "-duration", "-file", *flags)),
                *((f"content of {flag}", lambda o: o.write("s", text, 0o600), ["tablet", flag, "s"], {}) for flag in flags)]
        for w in table(t, office.copy(f"wrong{n}"), rows):
            t.check(w.code == 1, f"{w.what}: exit code")
        # In the library every argument in every place.
        for a in ((text, 0, None, None), (text[:-9], 1, password, None), ("x", 1, text, text), (locked, 0, text, None), (invited, 1, None, text), (text, 1, text, text)):
            opened(host, *a)
        for a in ((text, text, text), ("s", text, None)):
            host.call("bok_enroll_open", *a)
            host.call("bok_check", *a)
        host.call("bok_check", KEYED.replace("{keys}", "/k") + f"  junk: {text}\n", office.key.text, None)
    t.check(all(password.encode() not in x[1] for x in t.outputs), "the password is in no output")


# --- as documented, and with real nodes ---

@test(secs=7)
def readme(t):
    """The commands of the README: settings from /etc/bok, invitation, file, list"""
    program(t)
    trusted = workshop(t)
    follow_setup(t, trusted)
    office, (text, blocks) = Office.adopt(t, trusted), section("Adding a phone")
    create, invite = (b.strip() for _, b in blocks[:2])
    t.equal((create, invite), ("sudo bok invite -settings > phone.yml", "bok invite tablet"), "the commands that this test follows")
    inline = re.findall(r"`(bok invite [^`]+)`", text)
    encrypted = next((c for c in inline if "-file" in c), None)
    t.need(encrypted and "bok invite -list" in inline, f"more commands: {inline}")

    def shell(command):
        return office.window(command=["sh", "-c", command])
    # Before the settings exist, the program names the command that creates them.
    w, = wait_for_all([shell(invite)])
    t.check(w.code == 1 and f"create it once with: {create}\n" in w.err, f"without phone.yml: {w.err!r}")
    # The computer with the CA key is a node itself.
    with open("/etc/bok/config.yml", "w") as f:
        f.write(next(b for lang, b in section("Setting up a network")[1] if lang == "yaml" and b.startswith("# laptop")))
    r = t.run("sh", "-ec", create.replace("sudo ", ""), cwd=trusted, start_new_session=True)
    t.need(r.returncode == 0 and r.err == "", f"{create}: {r.err!r}")
    w = shell(invite).yes()
    _, o = w.scan()
    t.equal(w.finish(), 0, f"{invite}: exit code")
    t.equal((o.cert.name, o.cert.networks, o.config), ("tablet", ["10.20.30.3/24"], office.read("phone.yml")), "content of the invitation")
    w = shell(encrypted).yes()
    t.equal(w.end(), 0, f"{encrypted}: exit code, {w.err!r}")
    p = open_invitation(office.read("tablet.invite"), False, re.search(CHECK, w.plain.split("Password:")[1])[0])
    t.secrets.update(forms("second node key", p.hash))
    t.check(p.cert.networks == o.cert.networks and p.hash != o.hash, "the same name again: same address, new key")
    r = t.run("sh", "-ec", "bok invite -list", cwd=trusted, start_new_session=True)
    t.equal(sorted(x.split()[-1] for x in r.out.splitlines()), sorted(x.cert.fingerprint.hex() for x in (o, p)), "both certificates in the list")
    for x in (o, p):
        finger = x.cert.fingerprint.hex()
        t.check(finger in t.run("bok-cert", "print", "-json", "-path", f"{trusted}/phones/{finger}.crt").out, "bok-cert shows the fingerprint that is the name of the file")


@test(secs=22)
def complete(t):
    """Settings of a lighthouse, invitation, QR codes, and a tunnel. Then a renewal with a new network key, and a file"""
    net = Network(t)
    host = library(t)
    host.end()
    program(t)
    lab, desk, phone = net.lab, net.desk, net.phones[0]
    office = Office.adopt(t, desk.dir)
    lab.public("L").start("LB")
    r = office.command("-settings", "-config", lab.L.config_path)
    t.need(r.returncode == 0, f"-settings of the lighthouse: {r.err}")
    desk.write("phone.yml", r.out)
    keys_seen = set()

    def join(what, text, scanned, password=None):
        """What the app does: open the text, find the network, check, start."""
        stored = net.stored.get(phone.name)
        a = net.call(phone, "bok_invite_open", text, scanned, password, stored and stored["pki"]["ca"])
        t.need("pki" in a, f"{what}: bok_invite_open: {str(a)[:300]}")
        t.equal((a["known"], a["network"], a["config"]), (bool(stored), "example-net", desk.read("phone.yml")), f"{what}: result")
        t.check(not stored or a["created"] >= stored["created"], f"{what}: created later")
        t.add_pem("node key of the phone", a["pki"]["key"])
        c = phone.host.check(a["config"], a["keys"], json.dumps(a["pki"]))
        t.need("error" not in c, f"{what}: bok_check accepts the result: {c}")
        # The nodes of the network have the addresses 10 and 2.
        t.equal((c["networks"], c["certificate"]["name"]), (["10.20.30.11/24"], "tablet"), f"{what}: certificate")
        t.check(a["pki"]["key"] not in keys_seen, f"{what}: a new node key")
        keys_seen.add(a["pki"]["key"])
        phone.vpn, net.stored[phone.name] = "10.20.30.11", a
        net.restart(phone)
        net.works(what)
        t.equal([p["lighthouse"] for p in phone.peers() if p["vpn_addrs"] == [lab.L.vpn]], [True], f"{what}: the lighthouse")

    def show():
        w = office.window("tablet").yes()
        text, _ = w.scan()
        t.equal(w.finish(), 0, f"exit code: {w.err!r}")
        return text

    def nodes_get(*keys):
        for n in (lab.L, lab.B):
            n.keys = list(keys)
            n.reload()
    join("invitation", show(), 1)
    # The change of the network key: the nodes learn it first, then the phone gets it with a renewal.
    old, new = desk.key, t.add_key(wire.Key())
    nodes_get(old, new)
    desk.write("keys", f"{new.text}\n{old.text}\n", 0o600)
    join("renewal", show(), 1)
    t.equal([k["fingerprint"] for k in phone.status()["keys"]], [new.fingerprint, old.fingerprint], "keys of the phone")
    nodes_get(new, old)
    net.works("nodes with the new key")
    w = office.window("tablet", "-file", "tablet.invite").yes()
    t.equal(w.end(), 0, f"-file: {w.err!r}")
    password, text = re.search(CHECK, w.plain.split("Password:")[1])[0], desk.read("tablet.invite")
    for what, code, secret in (("without a password", "password_needed", None), ("with another one", "password_wrong", new_password())):
        t.equal(net.call(phone, "bok_invite_open", text, 0, secret, None).get("code"), code, f"the file {what}")
    join("file", text, 0, password)
    t.equal(len(office.phones()), 3, "three certificates for this phone")
    office.keeps_quiet("complete run", password)
