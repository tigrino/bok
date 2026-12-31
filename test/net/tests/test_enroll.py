"""Enrolment of phones (DESIGN 13, ARCHITECTURE 7.2). One end is the product, the other one is
the suite's own implementation in lib/enroll.py. Some tests use the product at both ends."""
import codecs
import json
import os
import pty
import random
import re
import select
import signal
import stat
import termios
import time

import enroll
import qr
import wire
from enroll import Authority, EnrollError, Phone, Request, content, reply, seal, sign_content, to_text
from harness import Abort, forms, test
from lab import Lab
from library import Host, base_config, put

CONFIG = "# für alle Telefone\nbok: {}\n"
CHECK = "[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}"
KEY = [bytes(range(i, i + 32)) for i in range(1, 6)]


def library(t):
    """A host whose library knows the enrolment. Without the field, it has none (12.3)."""
    host = Host(t)
    if "enroll" not in host.json("bok_version"):
        t.skip("the library has no enrolment yet")
    t.equal(host.json("bok_version")["enroll"], 1, "version of the formats")
    return host


def program(t):
    r = t.run(t.bok, "enroll")
    if "unknown command" in r.err:
        t.skip("the program has no bok enroll yet")


def secret_phone(t, *args, **options):
    """A phone whose private keys must not appear in any output."""
    p = Phone(*args, **options)
    for label, raw in (("node key", p.node), ("encryption key", p.encryption)):
        t.secrets.update(forms(f"{label} of {p.name!r}", raw))
    return p


def open_reply(host, phone, text, known=None):
    r = host.call("bok_enroll_open", phone.state if isinstance(phone, Phone) else phone, text, known)
    # The result contains the keys by purpose, an error does not.
    if '"code"' not in r[:12]:
        host.t.outputs = [x for x in host.t.outputs if x[1] != r.encode()]
    return json.loads(r)


def refused(t, host, what, code, phone, text, known=None, error=".+"):
    r = open_reply(host, phone, text, known)
    t.equal(sorted(r), ["code", "error"], f"{what}: fields")
    t.equal(r.get("code"), code, f"{what}: code, {str(r)[:300]}")
    t.check(re.fullmatch(error, r.get("error", "")), f"{what}: text {r.get('error')!r}")


# --- the suite's own implementation ---

VECTOR_REPLY = """bokrep1:Ow5Wf28pvtxnXdV07XeJMQs9LnaB83kLRmx3OxUh_s82V3lYNx6lLzWJkZPzh5TvBOuUk8BAUZTPeSUz
dqVf7pjG9suVC-fwWCNx_r52S_unDtzbmbVoHfaTklXcnZW6IIjqQFtT4HOyuV-HkAXiwKQoSVfqp3JYpknv9H3N
dvGVH8A0u2pIuGW6MC086oeh8wO635O32iQSUzfXz2Y44F7MCAuF7cg_O-rRdjIYpmclpCoP0dyqLMJ73H3UAgE1
C1JyOrINpccj_KZA6cbEkBhJVdw9hnx0CKd72iG3G9wpHAp4Jckw-RPekF1PuUIepiB3ku5QzSrkVr9wNdqcp3Eo
rCtJCzM4cpFbnMXp6eK66T7hHFBpJ9P1Z-pCZ_7h9JXD7eHT09PAmIhP_a1DJ9vZ8dGazLkrc3gz78ArdxLE9HwG
_6YY81ogJP6ZzPuqKZtzJVDBCwoZvmqBt1ZzzETwMMAjCOJBAmAk4fJHc0wRskJ6j-3GbB_f2Qd2m7YGy3GYr5sJ
b45BGVy2fjvmZg7zFhuTFwTeT3MXl8-mgBdVv-9xE3bzu90ZCENSBf5uMFzbFKs5PbNZNfSU2l9zjTYeAxyJ9luD
6QdrrZalbaWS2898VvxLIDJ_jKyySFSXULVBlKQOwuqwByU7xpxMq6UxPMPzaUTQt-5AOlmTS2eZoQ"""


def vector_parts():
    """The parties of the vectors in section 13.10. All keys are counting patterns."""
    ca = Authority(seed=bytes(range(0x40, 0x60)), start=1767225600, end=2082758400)
    return Phone("phone", bytes(range(32)), bytes(range(32, 64))), ca, bytes(range(0x80, 0xA0))


@test(secs=2, namespace=False)
def vectors(t):
    """The suite's own implementation gives all values of DESIGN 13.10"""
    phone, ca, key = vector_parts()
    q = phone.request
    t.equal(q.text, "bokreq1:j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF81gHLWNliA0a7qMprfkSE4OFHtIaKOO3XpZdDSzRZiVAVwaG9uZQ", "request")
    t.equal((q.hash.hex(), q.code), ("3b0e567f6f29bedc806ccb6be9a26c96ee35ffa6822987baa42392d35f10106c", "WFQG-WM6W-TZKC-FPQQ"), "hash and code")
    t.equal(phone.state, "bokstate1:AAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8FcGhvbmU", "state")
    t.equal((ca.cert.fingerprint.hex(), ca.cert.code), ("8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d", "7W2T-K3N7-R1QP-EB95"), "CA")
    cert = ca.issue("phone", q.node, 1767225600, 2082758399, ["10.20.30.7/24"], ["phones"])
    text = sign_content(ca, content(q.hash, [ca.cert], cert, [key], "bok: {}\n", 1798588800))
    t.check(text[-64:].hex().startswith("1fa19091965f52eeefa8718b2723f1e6"), "signature")
    made = seal(q, text, ephemeral=bytes(range(0x60, 0x80)))
    t.equal(made, "".join(VECTOR_REPLY.split()), "reply")
    o = phone.open(VECTOR_REPLY)
    t.equal((o.cert.name, o.cert.networks, o.cert.groups, o.keys, o.config, o.created), ("phone", ["10.20.30.7/24"], ["phones"], [key], "bok: {}\n", 1798588800),
            "content of the reply")


@test(secs=6, namespace=False)
def own_checks(t):
    """The suite's own implementation refuses changed texts, so it can judge replies of the program"""
    phone, ca, key = vector_parts()
    good = reply(phone.request, ca, [key], CONFIG)
    phone.open(good)

    def fails(what, func, code):
        try:
            func()
            got = "accepted"
        except EnrollError as e:
            got = e.code
        t.equal(got, code, what)
    raw = enroll.from_text("bokrep", good)
    for at in range(0, len(raw), 9):
        bad = bytearray(raw)
        bad[at] ^= 4
        fails(f"changed byte {at}", lambda: phone.open(to_text("bokrep", bytes(bad))), "other_device" if at < 8 else "format")
    fails("other request", lambda: Phone("phone").open(good), "other_device")
    fails("signature without context", lambda: phone.open(seal(phone.request, sign_content(
        ca, content(phone.request.hash, [ca.cert], ca.issue("phone", phone.request.node, networks=["10.20.30.7/24"]), [key], CONFIG), None))), "other_ca")
    fails("version", lambda: phone.open(good.replace("bokrep1", "bokrep2")), "version")
    fails("padding", lambda: phone.open(good + "="), "format")
    message = os.urandom(50)
    s = enroll.ed25519_sign(ca.seed, message, b"x")
    t.equal([enroll.ed25519_verify(ca.public, message, s, c) for c in (b"x", b"y", None)], [True, False, False], "Ed25519 with context")


# --- the library: request ---

@test(secs=3)
def request(t):
    """bok_enroll_request: form, code, state, fresh keys, and an existing node key"""
    host = library(t)
    seen = []
    for name in ("phone", "x", "Größe 5 (blau)", "電話"):
        r = json.loads(host.call("bok_enroll_request", name, None))
        t.outputs.pop()  # the state is a secret by purpose
        t.equal(sorted(r), ["check", "request", "state"], "fields")
        q, p = Request.parse(r["request"]), Phone.from_state(r["state"])
        t.equal((q.name, p.name), (name, name), "name in request and state")
        t.equal((q.code, p.request.text, p.existing), (r["check"], r["request"], False), "code, and the request that belongs to the state")
        t.check("\n" not in r["request"] and re.fullmatch(CHECK, r["check"]), f"form of the texts: {r['check']}")
        seen += [p.node, p.encryption]
    t.equal(len(set(seen)), 8, "all keys are new")
    pair = host.json("bok_generate_node_keys")
    r = json.loads(host.call("bok_enroll_request", "phone", pair["private_key"]))
    t.outputs.pop()
    p = Phone.from_state(r["state"])
    t.equal((p.node, p.existing), (enroll.from_pem(pair["private_key"])[0][1], True), "existing node key")
    t.equal(Request.parse(r["request"]).node, enroll.from_pem(pair["public_key"])[0][1], "its public key in the request")
    t.run(t.bok_cert, "keygen", "-curve", "P256", "-out-key", t.path("p.key"), "-out-pub", t.path("p.pub"))
    with open(t.path("p.key")) as f:
        p256 = t.add_pem("P256 key", f.read())
    ca = Authority()
    for what, bad in (("text", "hello"), ("public key", pair["public_key"]), ("P256", p256), ("CA key", t.add_pem("CA key", ca.key_pem)),
                      ("cut off", pair["private_key"][:60]), ("31 bytes", enroll.to_pem("NEBULA X25519 PRIVATE KEY", bytes(31)))):
        t.equal(json.loads(host.call("bok_enroll_request", "phone", bad)),
                {"code": "key", "error": "node key: not a private key for Curve25519"}, f"node key, {what}")


VALID_NAMES = ["a", "a" * 64, "ä" * 64, "phone 7", "Ünïcödé", "Телефон", "電話", "a/b\\c", "../../etc", '"quoted"', "$(id)", "e\u0301", "\u0627\u0644"]
INVALID_NAMES = ["", "a" * 65, "\U0001F600" * 64, " a", "a ", "a\nb", "a\tb", "a\x1bb", "a\x7fb", "a\u009bb", "a\u00a0b", "a\u200bb", "a\u202eb", "a\u2066b",
                 "a\ufeffb", "a\u2028b", "\u0301a", "a\u2800b", "a\ufe0fb", "a\u115fb", "a\u3164b", "a\u034fb", "a\ue000b", "a\u00adb", "a\u3000b"]


@test(secs=3)
def names(t):
    """Names that are allowed in a request, and those that are not (13.6)"""
    host = library(t)
    for name in VALID_NAMES:
        r = json.loads(host.call("bok_enroll_request", name, None))
        t.outputs.pop()
        t.check("request" in r and Request.parse(r["request"]).name == name, f"{name[:20]!r} is allowed: {str(r)[:80]}")
    for name in INVALID_NAMES + ["a\udcff"]:
        t.equal(json.loads(host.call("bok_enroll_request", name, None)), {"code": "name", "error": "name: not allowed"}, f"{name[:20]!r}")
    t.equal(json.loads(host.call("bok_enroll_request", None, None))["code"], "name", "NULL")


# --- the library: reply ---

@test(secs=2)
def open_vector(t):
    """bok_enroll_open gives the documented values for the vectors"""
    host = library(t)
    phone, ca, key = vector_parts()
    want = {"network": "example-net", "ca_check": "7W2T-K3N7-R1QP-EB95", "known": False, "created": "2026-12-30T00:00:00Z", "config": "bok: {}\n",
            "keys": wire.key_text(key) + "\n"}
    for known in (None, "", ca.cert.pem):
        r = open_reply(host, phone, VECTOR_REPLY, known)
        t.equal({k: r.get(k) for k in want}, {**want, "known": bool(known)}, f"values, known_ca {'given' if known else 'missing'}")
        t.equal(sorted(r), sorted([*want, "pki"]), "fields")
        t.equal((r["pki"]["ca"], r["pki"]["key"]), (ca.cert.pem, phone.node_pem), "CA and key")
        t.equal(enroll.from_pem(r["pki"]["cert"])[0][0], "NEBULA CERTIFICATE V2", "certificate")


@test(secs=4)
def open_reply_content(t):
    """Correct replies of the suite: everything arrives unchanged and is accepted by bok_check"""
    host = library(t)
    config = "# für alle Telefone\n" + json.dumps(base_config(), indent=1) + "\n"
    old, new = Authority("old-net"), Authority("new-net")
    for what, name, cas, keys in (("simple", "phone", [new.cert], KEY[:1]), ("four CAs and keys", "電話", [old.cert, new.cert, Authority("c").cert,
                                  Authority("d").cert], KEY[:4]), ("signer last", "phone", [old.cert, new.cert], KEY[1::-1])):
        phone = secret_phone(t, name)
        text = reply(phone.request, new, keys, config, cas=cas, groups=["phones", "x"], created=1700000000)
        for known in (None, new.cert.pem, old.cert.pem + new.cert.pem):
            r = open_reply(host, phone, text, known)
            t.need("error" not in r, f"{what}: accepted: {str(r)[:200]}")
            t.equal((r["network"], r["ca_check"], r["known"], r["created"]), ("new-net", new.cert.code, bool(known), "2023-11-14T22:13:20Z"), f"{what}: network")
            t.check(r["config"] == config, f"{what}: configuration unchanged")
            t.equal(r["keys"], "".join(wire.key_text(k) + "\n" for k in keys), f"{what}: network keys in their order")
            t.equal(r["pki"]["ca"], "".join(c.pem for c in cas), f"{what}: CAs in their order")
            t.equal(r["pki"]["key"], phone.node_pem, f"{what}: private key")
        c = host.check(r["config"], r["keys"], json.dumps(r["pki"]))
        t.equal((c.get("networks"), c.get("certificate", {}).get("name")), (["10.20.30.7/24"], name), f"{what}: bok_check: {str(c)[:200]}")
    # White space anywhere does not matter, and a reply can be opened again, also by another process.
    spaced = "\r\n\t ".join(text[i:i + 7] for i in range(0, len(text), 7)) + "\n\u00a0\n"
    t.check("error" not in open_reply(host, phone, spaced, None), "a text with white space")
    t.check("error" not in open_reply(Host(t, "second"), phone, text, None), "another process")
    # A CA of version 1, made by bok-cert.
    t.run(t.bok_cert, "ca", "-version", "1", "-name", "", "-out-crt", t.path("v1.crt"), "-out-key", t.path("v1.key"))
    if os.path.exists(t.path("v1.crt")):
        t.note(ca_without_name="possible")


@test(secs=6)
def open_codes(t):
    """Every error of bok_enroll_open, with content that is correct except for one point, and their order"""
    host = library(t)
    ca, other = Authority(), Authority("other-net")
    phone, renewing = secret_phone(t), secret_phone(t, existing=True)
    q = phone.request
    good = reply(q, ca, KEY[:1], CONFIG)
    t.check("error" not in open_reply(host, phone, good), "precondition: the unchanged reply is accepted")

    def bad(what, code, text, known=None, error=".+", who=phone):
        refused(t, host, what, code, who, text, known, error)
    # internal: the state
    for what, state in (("empty", ""), ("garbage", "hello"), ("request", q.text), ("cut off", phone.state[:-3]), ("other version", phone.state.replace("1:", "2:", 1)),
                        ("flag 2", to_text("bokstate", b"\x02" + enroll.from_text("bokstate", phone.state)[1:]))):
        bad(f"state, {what}", "internal", good, None, "state: damaged", state)
    # format and version
    for what, text, error in (("empty", "", "not a reply of Bok"), ("other text", "hello", "not a reply of Bok"), ("request", q.text, "not a reply of Bok"),
                              ("too long", good + " " * 65536, "longer than 64 KiB"), ("cut off", good[:-5], "damaged"), ("padding", good + "=", "damaged"),
                              ("one letter less", good[:-1], "damaged"), ("other alphabet", good + "+/", "damaged"), ("short", "bokrep1:AAAA", "damaged"),
                              ("text behind it", good + "\nregards", "damaged"), ("text before it", "hello " + good, "not a reply of Bok"),
                              ("ten digits", good.replace("1:", "1234567890:", 1), "not a reply of Bok"), ("NULL", None, "not a reply of Bok")):
        bad(what, "format", text, None, error)
    for version in ("2", "0", "01", "999999999"):
        bad(f"version {version}", "version", good.replace("1:", version + ":", 1), None, "made for another version of Bok")
    # other_device
    bad("reply for another phone", "other_device", reply(Phone().request, ca, KEY[:1], CONFIG), None, "made for another request")
    inner = content(Phone().request.hash, [ca.cert], ca.issue("phone", q.node, networks=["10.20.30.7/24"]), KEY[:1], CONFIG)
    bad("only the content names another request", "other_device", seal(q, sign_content(ca, inner)), None, "made for another request")
    # other_ca and ca
    bad("another CA", "other_ca", reply(q, other, KEY[:1], CONFIG), ca.cert.pem, "not signed by a CA of this network")
    same_name = Authority(ca.cert.name)
    bad("another CA of the same name", "other_ca", reply(q, same_name, KEY[:1], CONFIG, cas=[same_name.cert, ca.cert]), ca.cert.pem)
    same_key = Authority(ca.cert.name, ca.seed, ca.cert.not_before, ca.cert.not_after + 1)
    bad("another certificate for the same CA key", "other_ca", reply(q, same_key, KEY[:1], CONFIG), ca.cert.pem)
    bad("existing node key without known_ca", "other_ca", reply(renewing.request, ca, KEY[:1], CONFIG), None,
        "known_ca is needed for a request with an existing node key", renewing)
    for what, known in (("text", "hello"), ("private key", ca.key_pem), ("damaged", ca.cert.pem[:80])):
        bad(f"known_ca, {what}", "ca", good, known, "known_ca: not usable")
    t.check("error" not in open_reply(host, renewing, reply(renewing.request, ca, KEY[:1], CONFIG), ca.cert.pem), "existing node key with known_ca")
    # Order: the earlier step decides.
    bad("version before the request", "version", reply(Phone().request, ca, KEY[:1], CONFIG).replace("1:", "2:", 1))
    bad("request before known_ca", "other_device", reply(Phone().request, ca, KEY[:1], CONFIG), None, ".+", renewing)
    broken = bytearray(enroll.from_text("bokrep", reply(renewing.request, ca, KEY[:1], CONFIG)))
    broken[-1] ^= 1
    bad("known_ca before the decryption", "other_ca", to_text("bokrep", bytes(broken)), None, ".+", renewing)


def wrong_contents(ca, head, node, context):
    """Contents with one fault each, for the refusal with the code format. head are the first 32
    bytes, node is the public key that the certificate needs."""
    net = ["10.20.30.7/24"]
    cert = ca.issue("phone", node, networks=net)

    def form(cas=(ca.cert,), crt=cert, keys=KEY[:1], config=CONFIG, **more):
        return content(head, cas, crt, keys, config, **more)
    five = [Authority(f"n{i}").cert for i in range(4)] + [ca.cert]
    size = len(ca.cert.raw).to_bytes(2, "big")
    yield from (("no CA", form(())), ("five CAs", form(five)), ("no key", form(keys=[])), ("five keys", form(keys=KEY)), ("one key twice", form(keys=[KEY[0]] * 2)),
                ("one CA twice", form((ca.cert, ca.cert))), ("count of CAs too high", form(ca_count=2)), ("count of keys too high", form(keys=KEY[:1], config="", key_count=4)),
                ("255 CAs", form(ca_count=255)), ("NUL in the configuration", form(config="a\0b")), ("no UTF-8", form(config=b"\xff\xfe")),
                ("version 0", form().replace(b"\x02" + size, b"\x00" + size, 1)), ("version 3", form().replace(b"\x02" + size, b"\x03" + size, 1)),
                ("issuer is missing", form((five[0],))), ("wrong order", form((cert,), ca.cert)))
    signature = sign_content(ca, form(), context)[-64:]
    unknown = ca.issue("phone", node, networks=net, details=enroll.der(0x89, b"x"))
    for what, crt in (("key of another phone", ca.issue("phone", Phone().request.node, networks=net)), ("a CA", ca.issue("phone", node, networks=net, ca=True, issuer=ca.cert.fingerprint)),
                      ("signature of the content", ca.issue("phone", node, networks=net, signature=signature)), ("changed signature", ca.issue("phone", node, networks=net, signature=bytes(64))),
                      ("longer than the CA", ca.issue("phone", node, end=ca.cert.not_after + 5, networks=net)), ("before the CA", ca.issue("phone", node, ca.cert.not_before - 5, networks=net)),
                      ("curve P256", ca.issue("phone", node, networks=net, curve=1)), ("no address", ca.issue("phone", node)),
                      ("bytes behind the fields", ca.issue("phone", node, networks=net, extra=enroll.der(0x89, b"x"))),
                      ("changed unknown field", enroll.parse_cert(2, unknown.raw.replace(enroll.der(0x89, b"x"), enroll.der(0x89, b"y"))))):
        yield f"certificate, {what}", form(crt=crt)
    padded = Authority(seed=ca.seed, cert=ca.issue(ca.cert.name, ca.public, ca.cert.not_before, ca.cert.not_after, ca=True, extra=enroll.der(0x89, b"x")))
    if padded.cert.fingerprint != ca.cert.fingerprint:
        raise Abort("precondition: additional bytes do not change the fingerprint")
    yield "CA with bytes behind the fields", form((padded.cert,))
    short = Authority()
    short.cert = short.issue("x", bytes(31), ca=True)
    yield "CA with a public key of 31 bytes", form((short.cert,), short.issue("phone", node, networks=net))


@test(secs=8)
def open_hostile(t):
    """An attacker knows the request and encrypts whatever he wants. Everything wrong is refused"""
    host = library(t)
    ca, phone = Authority(), secret_phone(t)
    q = phone.request
    cert = ca.issue("phone", q.node, networks=["10.20.30.7/24"])

    def attempt(what, code, plain, signed=True, **options):
        for known in (None, ca.cert.pem):
            refused(t, host, f"{what}, known_ca {bool(known)}", code, phone, seal(q, sign_content(ca, plain) if signed else plain, **options), known)

    def form(cas=(ca.cert,), crt=cert, keys=KEY[:1], config=CONFIG, **more):
        return content(q.hash, cas, crt, keys, config, **more)
    t.check("error" not in open_reply(host, phone, seal(q, sign_content(ca, form()))), "precondition: the correct content is accepted")
    # Signatures.
    attempt("no signature", "other_ca", form() + bytes(64), False)
    attempt("signature without context", "other_ca", form() + enroll.ed25519_sign(ca.seed, form()), False)
    attempt("signature with another context", "other_ca", sign_content(ca, form(), b"bok enroll reply 2"), False)
    signed = sign_content(ca, form())
    for what, at in (("time", 34), ("network key", len(form()) - len(CONFIG.encode()) - 5), ("configuration", len(form()) - 3)):
        changed = bytearray(signed)
        changed[at] ^= 1
        attempt(f"changed {what}", "other_ca", bytes(changed), False)
    attempt("signature of another CA", "other_ca", sign_content(Authority(), form()), False)
    for what, plain in wrong_contents(ca, q.hash, q.node, b"bok enroll reply 1"):
        attempt(what, "format", plain)
    for n in range(0, 420, 13):
        attempt(f"content of {n} bytes", "format", signed[:n], False)
    # Nebula accepts an unknown field inside the details, which signature and fingerprint cover.
    unknown = ca.issue("phone", q.node, networks=["10.20.30.7/24"], details=enroll.der(0x89, b"x"))
    r = open_reply(host, phone, seal(q, sign_content(ca, form(crt=unknown))), ca.cert.pem)
    t.equal(r.get("pki", {}).get("cert"), unknown.pem, "a certificate with an unknown field in its details arrives unchanged")
    # HPKE.
    attempt("wrong info", "format", form(), info=b"bok enroll reply 1" + bytes(32))
    low = to_text("bokrep", q.hash[:8] + bytes(32) + os.urandom(80))
    refused(t, host, "encapsulated key of low order", "format", phone, low)
    t.check(host.alive(), "the process survived all of them")


@test(secs=20, cost=2)
def open_damaged(t):
    """Changed bits, beginnings of a reply, random and huge texts: an error, quickly and without much memory"""
    host = library(t)
    ca, phone = Authority(), secret_phone(t)
    good = reply(phone.request, ca, KEY[:1], CONFIG)
    raw = enroll.from_text("bokrep", good)
    rng = random.Random(11)
    before = host.do("resources")["memory"]
    count = {}

    def attempt(what, text, codes=("format", "version", "other_device")):
        p = host.begin_call("bok_enroll_open", phone.state, text, None)
        r = json.loads(p.get(20))
        count[r.get("code")] = count.get(r.get("code"), 0) + 1
        t.check(r.get("code") in codes, f"{what}: {str(r)[:150]}")
        t.check(p.seconds < 1, f"{what}: took {p.seconds:.1f} s")
    for bit in range(0, len(raw) * 8, 7):
        bad = bytearray(raw)
        bad[bit // 8] ^= 1 << bit % 8
        attempt(f"changed bit {bit}", to_text("bokrep", bytes(bad)))
    for n in range(0, len(good), 5):
        attempt(f"first {n} characters", good[:n])
    for i in range(300):
        attempt("random bytes", to_text("bokrep", phone.request.hash[:8] * (i % 2) + rng.randbytes(rng.randrange(200))))
        attempt("random text", "".join(rng.choice("bokrep1:AZaz09-_ \n=") for _ in range(rng.randrange(80))))
    for what, text in (("10 MB", "bokrep1:" + "A" * 10_000_000), ("10 MB of white space", " " * 10_000_000), ("64 KiB", ("bokrep1:" + "A" * 65536)[:65536]),
                       ("many colons", ":" * 60000)):
        attempt(what, text)
    after = host.do("resources")["memory"]
    t.note(codes=count, memory_before=round(before), memory_after=round(after))
    t.check(after - before < 60, f"memory grew from {before:.0f} to {after:.0f} MiB")
    t.check("error" not in open_reply(host, phone, good), "the unchanged reply is still accepted")


@test(secs=4)
def trust(t):
    """Attackers with a CA of their own, exchanged and forwarded replies (table in ARCHITECTURE 7.2)"""
    host = library(t)
    ca, evil = Authority("example-net"), Authority("example-net")
    one, two = secret_phone(t, "one"), secret_phone(t, "two")
    r = open_reply(host, one, reply(one.request, evil, KEY[:1], CONFIG))
    t.check(r.get("known") is False and r.get("network") == "example-net", "at the first enrolment the name proves nothing")
    t.check(r.get("ca_check") == evil.cert.code != ca.cert.code, "the code of the CA shows the difference")
    a, b = reply(one.request, ca, KEY[:1], CONFIG), reply(two.request, ca, KEY[:1], CONFIG)
    refused(t, host, "replies of two phones exchanged", "other_device", one, b)
    refused(t, host, "replies of two phones exchanged, other way", "other_device", two, a, ca.cert.pem)
    again = secret_phone(t, "one", node=one.node)
    refused(t, host, "an old reply for a new request with the same node key", "other_device", again, a, ca.cert.pem)
    # Phone one is dishonest: it decrypts its reply and passes the signed content on to phone two.
    plain = enroll.hpke_open(one.encryption, b"bok enroll reply 1" + one.request.hash, enroll.from_text("bokrep", a)[8:])
    refused(t, host, "signed content encrypted again for another phone", "other_device", two, seal(two.request, plain), ca.cert.pem)
    # Two replies for one request: both open, the time tells them apart.
    first, second = (reply(one.request, ca, KEY[:1], CONFIG, created=1790000000 + i) for i in range(2))
    times = [open_reply(host, one, x, ca.cert.pem)["created"] for x in (second, first)]
    t.check(times[0] > times[1], f"time of creation of two replies: {times}")


@test(secs=3)
def change_ca(t):
    """The steps of a change of the CA: each reply opens with the CAs of the one before, a skipped step does not"""
    host = library(t)
    old, new = Authority("example-net"), Authority("example-net")
    known = old.cert.pem
    for what, signer, cas in (("step 1, the old CA introduces the new one", old, [old.cert, new.cert]), ("step 2, the new CA signs", new, [new.cert, old.cert]),
                              ("step 3, only the new CA", new, [new.cert])):
        phone = secret_phone(t)
        text = reply(phone.request, signer, KEY[:1], CONFIG, cas=cas)
        r = open_reply(host, phone, text, known)
        t.need(r.get("known") is True, f"{what}: {str(r)[:200]}")
        known = r["pki"]["ca"]
        t.equal(known, "".join(c.pem for c in cas), f"{what}: the stored CAs are replaced completely")
        if signer is new:
            refused(t, host, f"{what}, for a phone that missed step 1", "other_ca", phone, text, old.cert.pem)
    phone = secret_phone(t)
    refused(t, host, "the old CA after step 3", "other_ca", phone, reply(phone.request, old, KEY[:1], CONFIG), known)


# --- the program: bok enroll ---

class Desk:
    """The computer with the CA key: a directory with all files that bok enroll needs."""

    def __init__(self, t, name="desk", ca_name="example-net", *options, env=None):
        self.t, self.dir = t, t.path(name)
        os.makedirs(self.dir)
        r = t.run(t.bok_cert, "ca", "-name", ca_name, "-out-crt", f"{self.dir}/ca.crt", "-out-key", f"{self.dir}/ca.key", *options,
                  env={**os.environ, **(env or {})})
        t.need(r.returncode == 0, f"bok-cert ca: {r.err}")
        if not env:
            self.ca = Authority.load(f"{self.dir}/ca.crt", f"{self.dir}/ca.key") if "P256" not in options else None
            with open(f"{self.dir}/ca.key") as f:
                t.add_pem("CA key", f.read())
        self.key = t.add_key(wire.Key())
        self.write("keys", self.key.text + "\n", 0o600)
        self.template = "# for all phones\n" + json.dumps(base_config(), indent=1) + "\n"
        self.write("phone.yml", self.template)

    def write(self, name, text, mode=0o644):
        path = f"{self.dir}/{name}"
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def exists(self, name):
        return os.path.exists(f"{self.dir}/{name}")

    def read(self, name):
        with open(f"{self.dir}/{name}") as f:
            return f.read()

    def arguments(self, request, *flags, out="out.reply", networks="10.20.30.7/24"):
        """The command line. request is a text, which goes to a file, or -."""
        if request != "-":
            self.write("request.txt", request)
            request = "request.txt"
        return ["enroll", *(["-networks", networks] if networks else []), "-template", "phone.yml", "-out", out, *flags, request]

    def run(self, request, *flags, input=None, **options):
        """Without a terminal. The session of its own takes the test's one away."""
        # DEVNULL is no terminal either.
        return self.t.run(self.t.bok, *self.arguments(request, *flags, **options), cwd=self.dir, input=input or b"", start_new_session=True)

    def refused(self, what, error, request, *flags, out="out.reply", **options):
        before = sorted(os.listdir(self.dir))
        r = self.run(request, *flags, out=out, **options)
        t = self.t
        t.check(r.returncode == 1 and re.search(f"(?m)^bok: {error}$", r.err), f"{what}: code {r.returncode}, expected {error!r}, got {r.err[-400:]!r}")
        t.equal(sorted(set(os.listdir(self.dir)) - {"request.txt"}), [f for f in before if f != "request.txt"], f"{what}: no file was written")
        t.check("bokrep1:" not in r.out + r.err, f"{what}: no reply in the output")
        return r


@test(secs=6, namespace=False)
def program_reply(t):
    """bok enroll with -check: files, output, certificate and content of the reply"""
    program(t)
    desk = Desk(t)
    phone = secret_phone(t, "phone")
    q = phone.request
    r = desk.run(q.text + "\n", "-name", "phone", "-groups", "phones,x", "-check", q.code)
    t.need(r.returncode == 0, f"bok enroll: {r.err}")
    for name in ("out.reply", "out.reply.crt"):
        t.equal(stat.S_IMODE(os.stat(f"{desk.dir}/{name}").st_mode), 0o600, f"mode of {name}")
    text, now = desk.read("out.reply"), time.time()
    o = phone.open(text)
    c = o.cert
    t.equal((c.name, c.networks, c.groups, c.is_ca, c.unsafe, c.version), ("phone", ["10.20.30.7/24"], ["phones", "x"], False, [], desk.ca.cert.version), "certificate")
    t.equal(([x.raw for x in o.cas], o.keys, o.config), ([desk.ca.cert.raw], [desk.key.secret], desk.template), "CA, network key and unchanged template")
    start = max(now - 300, desk.ca.cert.not_before)
    t.check(abs(c.not_before - start) < 10, f"valid from {c.not_before - now:.0f} s, the CA from {desk.ca.cert.not_before - now:.0f} s")
    t.check(c.not_after <= desk.ca.cert.not_after and c.not_after > now + 364 * 86400, f"valid for {(c.not_after - now) / 86400:.0f} days")
    t.check(abs(o.created - now) < 10, "time of creation")
    t.equal(enroll.from_pem(desk.read("out.reply.crt"))[0][1], c.raw, "the certificate in its own file")
    finger = json.loads(t.run(t.bok_cert, "print", "-json", "-path", f"{desk.dir}/out.reply.crt").out)[0]["fingerprint"]
    t.equal(finger, c.fingerprint.hex(), "fingerprint")
    t.check(finger in r.out and re.search(r"(?m)^Certificate: out\.reply\.crt, fingerprint", r.out), f"the result shows the fingerprint: {r.out!r}")
    t.check(re.search(rf"(?m)^Reply: +out\.reply, {len(text.strip())} characters$", r.out), "and the length of the reply")
    for part in ('"phone"', "10.20.30.7/24", '"phones"', desk.key.fingerprint, '"example-net"', desk.ca.cert.code):
        t.check(part in r.err, f"the summary goes to stderr without a terminal and contains {part}")
    t.check("bokrep1:" not in r.out + r.err, "the reply is not printed")
    # Several CAs, several keys, a duration, another name, and a code as people type it.
    second = Desk(t, "second")
    desk.write("both.crt", desk.read("ca.crt") + second.read("ca.crt"))
    desk.write("two", second.key.text + "\n# old\n" + desk.key.text + "\n", 0o600)
    typed = q.code.replace("-", " ").lower().replace("0", "o").replace("1", "l")
    r = desk.run(q.text, "-ca-crt", "both.crt", "-keys", "two", "-duration", "48h", "-name", "Größe", "-check", typed, out="b.reply")
    t.need(r.returncode == 0, f"other flags: {r.err}")
    o = phone.open(desk.read("b.reply"))
    t.equal(([x.fingerprint for x in o.cas], o.keys, o.cert.name), ([desk.ca.cert.fingerprint, second.ca.cert.fingerprint], [second.key.secret, desk.key.secret],
            "Größe"), "CAs, keys and name")
    t.check(abs(o.cert.not_after - time.time() - 48 * 3600) < 20, "duration")
    t.check("\\u00f6" in r.err, "a name outside ASCII is shown with its numbers too")


@test(secs=8, namespace=False)
def program_errors(t):
    """The errors of bok enroll (13.7). No file is written in any of these cases"""
    program(t)
    desk = Desk(t, "desk", "example-net", "-duration", "1000h", "-groups", "phones,x")
    phone = secret_phone(t)
    q = phone.request
    ok = ("-name", "phone", "-check", q.code)
    esc = re.escape
    for what, text, error in (("empty", "", "request: .+"), ("reply", reply(q, desk.ca, KEY[:1], CONFIG), "request: not a request of Bok"),
                              ("cut off", q.text[:-4], "request: damaged"), ("version", q.text.replace("1:", "2:", 1), "request: made for another version of Bok"),
                              ("text behind it", q.text + "\nregards\n", "request: damaged"), ("text before it", "Hello\n" + q.text, "request: not a request of Bok"),
                              ("above 64 KiB", q.text + " " * 65536, "request: longer than 64 KiB"), ("two requests", q.text + "\n" + Phone().request.text, "request: damaged"), ("wrong length", to_text("bokreq", q.raw + b"x"), "request: .+")):
        desk.refused(f"request, {what}", error, text, *ok)
    r = desk.run("-", *ok, input=(q.text + " " * 65536).encode())
    t.check(r.returncode == 1 and "bok: request: longer than 64 KiB\n" in r.err, f"above 64 KiB from a pipe: {r.err!r}")
    for name in INVALID_NAMES:
        desk.refused(f"name {name[:10]!r} in the request", "request: .+", Phone(name).request.text, *ok)
        if name:
            desk.refused(f"-name {name[:10]!r}", "name: not allowed, use -name", q.text, "-name", name, "-check", q.code)
    wrong = "the code does not belong to this request, nothing was signed"
    for code in ("AAAA-AAAA-AAAA-AAAA", Phone().request.code, q.code[:-1], q.code[:-1] + ("0" if q.code[-1] != "0" else "2"), q.code + "0", q.code[:4], desk.ca.cert.code):
        r = desk.refused(f"code {code}", wrong, q.text, "-name", "phone", "-check", code)
        t.check(q.code not in r.out + r.err and q.code.replace("-", "") not in r.out + r.err, "the expected code is not shown")
    desk.refused("no terminal", "no terminal for the question, use -check", q.text)
    desk.refused("-check without -name or -cert", "-check needs -name or -cert", q.text, "-check", q.code)
    desk.refused("no networks", "-networks or -cert is missing", q.text, *ok, networks=None)
    base = desk.arguments(q.text, *ok)
    for what, args, error in (("template", [a for i, a in enumerate(base) if "-template" not in base[max(i - 1, 0):i + 1]], "-template is missing"),
                              ("out", [a for i, a in enumerate(base) if "-out" not in base[max(i - 1, 0):i + 1]], "-out is missing"),
                              ("request", base[:-1], "enroll needs the file with the request as its last argument, or - for a pipe"),
                              ("one request", [*base, "request.txt"], "enroll needs the file with the request as its last argument, or - for a pipe")):
        r = t.run(t.bok, *args, cwd=desk.dir, start_new_session=True)
        t.equal((r.returncode, r.err.splitlines()), (1, [f"bok: {error}", 'Run "bok enroll -h" for the usage.']), f"without {what}")
    desk.refused("empty group", "groups: entry 2 is empty", q.text, *ok, "-groups", "phones,,x")
    for value, error in (("10.20.30.7", "networks: entry 1 is not an address with a prefix length"), ("10.20.30.7/24,x", "networks: entry 2 is not an address with a prefix length")):
        desk.refused(f"networks {value}", error, q.text, *ok, networks=value)
    desk.refused("duration beyond the CA", "duration: longer than the validity of the CA", q.text, *ok, "-duration", "1001h")
    for value in ("0s", "-1h"):
        desk.refused(f"duration {value}", "duration: must be positive", q.text, *ok, "-duration", value)
    desk.refused("a group that the CA does not allow", "certificate: .+", q.text, *ok, "-groups", "admins")
    # Files.
    for name, flag in (("ca.crt", "-ca-crt"), ("ca.key", "-ca-key"), ("keys", "-keys"), ("phone.yml", "-template")):
        r = desk.refused(f"{flag} missing", ".*nowhere.*", q.text, *ok, flag, "nowhere")
    for name, flag in (("ca.key", "-ca-key"), ("keys", "-keys")):
        desk.write("open", desk.read(name), 0o644)
        desk.refused(f"{flag} open to all", r".*accessible to all users \(mode 0644\)", q.text, *ok, flag, "open")
    os.mkfifo(f"{desk.dir}/pipe", 0o600)
    for flag in ("-ca-key", "-keys", "-template", "-ca-crt"):
        desk.refused(f"{flag} is a pipe", ".*not a regular file.*", q.text, *ok, flag, "pipe")
    desk.write("large.yml", "#" * 32769)
    desk.refused("large template", ".+", q.text, *ok, "-template", "large.yml")
    for name in ("there", "there2.crt"):
        desk.write(name, "x")
        desk.refused(f"{name} exists", esc(name) + ": already exists", q.text, *ok, out=name.removesuffix(".crt"))
        t.equal(desk.read(name), "x", "the existing file is unchanged")
    other = Desk(t, "other")
    desk.write("other.key", other.read("ca.key"), 0o600)
    desk.refused("key of another CA", "CA key: does not belong to the first CA certificate", q.text, *ok, "-ca-key", "other.key")
    p256 = Desk(t, "p256", "example-net", "-curve", "P256")
    p256.refused("CA with P256", "CA certificate: uses the curve P256, enrolment needs Curve25519", q.text, *ok)
    old = Authority(start=1700000000, end=1700003600)
    desk.write("old.crt", old.cert.pem)
    desk.write("old.key", t.add_pem("old key", old.key_pem), 0o600)
    desk.refused("expired CA", "CA certificate: expired", q.text, *ok, "-ca-crt", "old.crt", "-ca-key", "old.key")
    now = int(time.time())
    future = Authority(start=now + 3600)
    desk.write("future.crt", future.cert.pem)
    desk.write("future.key", t.add_pem("future key", future.key_pem), 0o600)
    desk.refused("CA that is not valid yet", "CA certificate: not valid yet", q.text, *ok, "-ca-crt", "future.crt", "-ca-key", "future.key")
    for what, text, error in (("the same CA twice", desk.read("ca.crt") * 2, ".*number 2.*|CA certificate: .*appears twice"),
                              ("a certificate of a phone", desk.read("ca.crt") + desk.ca.issue("x", q.node, networks=["10.20.30.9/24"]).pem,
                               "CA certificate: number 2 is not the certificate of a CA"),
                              ("five CAs", desk.read("ca.crt") + "".join(Authority(f"n{i}").cert.pem for i in range(4)), ".*more than four certificates"),
                              ("no certificate", "hello\n", ".*not a certificate of Nebula")):
        desk.write("cas.crt", text)
        desk.refused(what, error, q.text, *ok, "-ca-crt", "cas.crt")
    desk.write("node.key", phone.node_pem, 0o600)
    desk.refused("a node key as CA key", ".*not the private key of a CA", q.text, *ok, "-ca-key", "node.key")
    v1 = Desk(t, "v1", "example-net", "-version", "1")
    for value in ("2001:db8::7/64", "10.20.30.7/24,10.40.50.7/24"):
        v1.refused(f"version 1 with {value}", "networks: a CA of version 1 allows exactly one IPv4 address", q.text, *ok, networks=value)
    r = v1.run(q.text, *ok)
    t.need(r.returncode == 0, f"version 1 with one address: {r.err}")
    c = phone.open(v1.read("out.reply")).cert
    t.equal((c.version, c.networks, c.name), (1, ["10.20.30.7/24"], "phone"), "certificate of version 1")


@test(secs=6, namespace=False)
def program_template(t):
    """The template: no secret, no certificates, and everything that bok_check refuses"""
    program(t)
    desk = Desk(t)
    phone = secret_phone(t)
    q, ok = phone.request, ("-name", "phone", "-check", phone.request.code)
    base = base_config()

    def bad(what, error, template):
        desk.write("t.yml", template if isinstance(template, str) else json.dumps(template))
        desk.refused(what, error, q.text, *ok, "-template", "t.yml")
    secret = "template: contains a secret"
    bad("network key", secret, {**base, "x": desk.key.text})
    bad("network key in a comment", secret, desk.template + f"# {desk.key.text}\n")
    bad("private key", secret, {**base, "x": t.add_pem("node key", Phone().node_pem)})
    bad("state of a request", secret, desk.template + f"# {secret_phone(t).state}\n")
    for name in ("ca", "cert", "key"):
        bad(f"pki.{name}", rf"template: pki\.{name} must not be set, the reply contains it", put(base, f"pki.{name}", "/etc/bok/x"))
    bad("no section", "template: no bok section in config", "a: 1\n")
    # YAML turns the escape sequence into the first letter of the key, which a search in the text misses.
    bad("key with an escape sequence", secret, desk.template + f'x: "\\x62{desk.key.text[1:]}"\n')
    bad("NUL", "template: not a text in UTF-8", desk.template + "# \0\n")
    bad("a limit of the library", "template: config: larger than 4 MiB when its aliases are expanded",
        "bok: {}\nx: &x " + "a" * 2000 + "\ny: [" + ", ".join(["*x"] * 5000) + "]\n")
    bad("YAML", "(?s:template: config: yaml: .*)", "a: [")
    bad("unknown option", r"template: config:\d+: bok\.x: unknown option", put(base, "bok.x", 1))
    bad("refused value", r"template: listen\.batch: must not be above 1024", put(base, "listen.batch", 5000))
    bad("firewall rule", "(?s:template: .+)", put(base, "firewall.inbound", [{"port": "x"}]))
    desk.write("t.yml", json.dumps(put(put(base, "pki.blocklist", ["00" * 32]), "sshd", {"enabled": True})))
    r = desk.run(q.text, *ok, "-template", "t.yml")
    t.check(r.returncode == 0 and "Warning: sshd is ignored in the library" in r.err, f"other options of pki are allowed, warnings are shown: {r.err!r}")


class Terminal:
    """A program with a terminal of its own, for questions and answers. stdin and stdout can be
    something else, as with a pipe in a shell. size contains columns and rows of the window."""

    def __init__(self, t, command, cwd, stdin=None, env=None, size=None):
        self.t, self.text = t, ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")  # a read can end inside a character
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(cwd)
            if size:
                termios.tcsetwinsize(0, size[::-1])
            if stdin is not None:
                r, w = os.pipe()
                os.write(w, stdin)
                os.close(w)
                os.dup2(r, 0)
            os.execvpe(command[0], command, {**os.environ, "TERM": "xterm", **(env or {})})

    def read(self):
        return self.decoder.decode(os.read(self.fd, 65536))

    def until(self, pattern, seconds=20, needed=True):
        """Reads until the text since the last call contains a pattern. Returns that text, or None
        if it does not come and is not needed."""
        end, new = time.monotonic() + seconds, ""
        while not re.search(pattern, new):
            if time.monotonic() > end:
                self.text += new
                if not needed:
                    return None
                raise Abort(f"the terminal does not show {pattern!r}: {new[-500:]!r}")
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    new += self.read()
                except OSError:  # the program has ended
                    if re.search(pattern, new):
                        break
                    raise Abort(f"the program ended without {pattern!r}: {new[-500:]!r}") from None
        self.text += new
        return new

    def type(self, text):
        time.sleep(0.1)  # what comes before the question has been printed completely is discarded
        os.write(self.fd, text.encode())

    def paste(self, text):
        """A text in several parts, as a terminal delivers it. The pauses are shorter than the
        tenth of a second after which bok enroll regards the input as finished (13.7)."""
        time.sleep(0.1)
        raw = text.encode()
        for at in range(0, len(raw), 60):
            os.write(self.fd, raw[at:at + 60])
            time.sleep(0.02)

    def end(self, seconds=20):
        """Reads the rest. Returns the exit code."""
        limit = time.monotonic() + seconds
        while time.monotonic() < limit:
            try:
                if select.select([self.fd], [], [], 0.2)[0]:
                    self.text += self.read()
            except OSError:
                break
        try:
            os.kill(self.pid, 0 if time.monotonic() < limit else signal.SIGKILL)
        except ProcessLookupError:
            pass
        code = os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])
        os.close(self.fd)
        self.t.outputs.append(("terminal", self.text.encode()))
        return code


QUESTION, PASSPHRASE = "Code on the phone: ", "Passphrase of the CA key: ?"


@test(secs=14, namespace=False)
def dialogue(t):
    """The questions on a terminal: the code, three attempts, an empty answer, the passphrase"""
    program(t)
    desk, phone = Desk(t), secret_phone(t)
    q = phone.request

    def ask(what, answers, code, **options):
        term = Terminal(t, [t.bok, *desk.arguments(q.text, out=options.pop("out", "out.reply"))], desk.dir, **options)
        for a in answers:
            term.until(QUESTION)
            term.type(a + "\n")
        got = term.end()
        t.equal(got, code, f"{what}: exit code, {term.text[-300:]!r}")
        t.check(q.code not in term.text.replace("\r", "").replace("".join(answers), ""), f"{what}: the expected code is not shown")
        return term
    for what, answers in (("empty answer", [""]), ("three wrong codes", ["x", "AAAA-AAAA-AAAA-AAAA", Phone().request.code])):
        term = ask(what, answers, 1)
        t.check(not desk.exists("out.reply") and not desk.exists("out.reply.crt"), f"{what}: nothing was written")
    t.check("the code does not belong to this request, nothing was signed" in term.text, "the message after three attempts")
    term = ask("lower case and spaces after a wrong answer", ["wrong", q.code.lower().replace("-", " ")], 0)
    text = term.text.replace("\r", "")
    for line in ('Name:      "phone"', "Networks:  10.20.30.7/24", 'CA:        "example-net", signs', f"\nCode of the network: {desk.ca.cert.code}\n", "Ask the user for the code on the phone"):
        t.check(line in text, f"the terminal shows: {line}")
    phone.open(desk.read("out.reply"))
    t.check("no code, nothing was signed" in ask("empty answer again", [""], 1, out="empty.reply").text, "the message after an empty answer")
    # A correct code with more input directly behind it was pasted, and may come from an attacker.
    term = Terminal(t, [t.bok, *desk.arguments(q.text, out="pasted.reply")], desk.dir)
    term.until(QUESTION)
    term.type(q.code + "\nmore\n")
    term.until(QUESTION)
    t.check(not desk.exists("pasted.reply"), "a pasted correct code with a second line is not accepted")
    term.type(q.code + "\nincomplete line")
    term.until(QUESTION)
    term.type(q.code + "\n")
    t.equal((term.end(), desk.exists("pasted.reply")), (0, True), "the same code, typed alone, is accepted")
    # The request from a pipe, the questions on the terminal at the same time.
    term = Terminal(t, [t.bok, *desk.arguments("-", out="pipe.reply")], desk.dir, stdin=(q.text + "\n").encode())
    term.until(QUESTION)
    term.type(q.code + "\n")
    t.equal(term.end(), 0, f"request from a pipe: {term.text[-300:]!r}")
    phone.open(desk.read("pipe.reply"))
    # The request from the terminal itself is refused.
    term = Terminal(t, [t.bok, *desk.arguments("-", out="none.reply")], desk.dir)
    t.equal(term.end(), 1, "request from the terminal: exit code")
    t.check("request: must come from a file or a pipe, not from the terminal" in term.text, f"message: {term.text[-300:]!r}")
    # Signals that end the program.
    for number in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP):
        term = Terminal(t, [t.bok, *desk.arguments(q.text, out="signal.reply")], desk.dir)
        term.until(QUESTION)
        os.kill(term.pid, number)
        t.check(term.end() != 0 and not desk.exists("signal.reply"), f"{number.name} ends the program without a reply")
    # A CA key with a passphrase.
    locked = Desk(t, "locked", "example-net", "-encrypt", "-argon-memory", "65536", "-argon-iterations", "1", env={"NEBULA_CA_PASSPHRASE": "correct horse"})
    for answers, code in ((["wrong", "correct horse"], 0), (["a", "b", "c"], 1)):
        term = Terminal(t, [t.bok, *locked.arguments(q.text, out=f"l{code}.reply")], locked.dir)
        term.until(QUESTION)
        term.type(q.code + "\n")
        for a in answers:
            term.until(PASSPHRASE)
            term.type(a + "\n")
        t.equal(term.end(), code, f"passphrases {answers}: exit code, {term.text[-300:]!r}")
        t.equal(locked.exists(f"l{code}.reply"), code == 0, "a reply only with the right passphrase")
        t.check("correct horse" not in term.text, "the passphrase is not shown")
    t.check("CA key: wrong passphrase or damaged file" in term.text, "the message after three passphrases")
    locked.refused("passphrase without a terminal", "CA key: needs a passphrase, but there is no terminal", q.text, "-name", "phone", "-check", q.code)
    phone.open(locked.read("l0.reply"))


@test(secs=14, namespace=False)
def pasted_attack(t):
    """Messages that contain more than a request, in a real shell: no code accepted, nothing executed"""
    program(t)
    desk = Desk(t)
    evil = Phone("phone")
    marker = t.path("executed")
    # Control characters for signals, end of input, and stopping the program are part of some messages.
    typed = {f"key {name}": f"{evil.request.text}\n{char}\ntouch {marker}\n{char}touch {marker}\n"
             for name, char in (("Ctrl-C", "\x03"), ("Ctrl-backslash", "\x1c"), ("Ctrl-Z", "\x1a"), ("Ctrl-D", "\x04"))}
    attacks = {**typed, "code": f"{evil.request.text}\n{evil.request.code}\n", "commands": f"{evil.request.text}\n\n\n\ntouch {marker}\n"}
    for name, text in attacks.items():
        desk.refused(f"{name}, as a file", "request: damaged", text, "-name", "phone", "-check", evil.request.code)
        r = desk.run("-", "-name", "phone", "-check", evil.request.code, input=text.encode())
        t.check(r.returncode == 1 and "request: damaged" in r.err, f"{name}, through a pipe: {r.err!r}")
        r = t.run(t.bok, *desk.arguments("-")[:-1], evil.request.text, cwd=desk.dir, start_new_session=True)
        t.check(r.returncode == 1 and not desk.exists("out.reply"), "the request as an argument")
        # An honest request lies in the file, the message of the attacker is pasted at the question.
        for times in (1, 3):
            desk.write("request.txt", Phone("phone").request.text)
            shell = Terminal(t, ["sh", "-i"], desk.dir, env={"PS1": "ready> ", "ENV": ""})
            shell.until("ready> ")
            shell.type(" ".join([t.bok, *desk.arguments(Phone("phone").request.text)]) + "\n")
            shell.until(QUESTION)
            shell.paste(text * times)
            # Each line is an answer. If the program still asks, the administrator gives up.
            if not shell.until("ready> ", 3, needed=False):
                shell.type("\n")
                shell.until("ready> ")
            time.sleep(0.5)
            shell.type("exit\n")
            shell.end()
            t.check(not desk.exists("out.reply"), f"{name}, pasted {times} times: no reply")
            t.check(not os.path.exists(marker), f"{name}, pasted {times} times: the shell executed nothing")
            if os.path.exists(marker):
                os.unlink(marker)
        shell = Terminal(t, ["sh", "-i"], desk.dir, env={"PS1": "ready> ", "ENV": ""})
        shell.until("ready> ")
        shell.type(" ".join([t.bok, *desk.arguments("-")]) + "\n")
        shell.until("ready> ")
        shell.type("exit\n")
        shell.end()
        t.check("must come from a file or a pipe" in shell.text and not desk.exists("out.reply"), "- on a terminal ends with an error")
    # Without protection the shell would execute it.
    shell = Terminal(t, ["sh", "-i"], desk.dir, env={"PS1": "ready> ", "ENV": ""})
    shell.until("ready> ")
    shell.type(f"touch {marker}\nexit\n")
    shell.end()
    t.check(os.path.exists(marker), "precondition: the terminal of this test does execute commands")


@test(secs=3, namespace=False)
def network_code(t):
    """The code of the network: at the end of bok enroll, also behind a QR code, and with bok network-code"""
    program(t)
    desk, second, q = Desk(t), Desk(t, "second", "old-net"), Phone().request
    line = f"Code of the network: {desk.ca.cert.code}"
    r = desk.run(q.text, "-name", "phone", "-check", q.code, "-qr")
    t.need(r.returncode == 0, f"bok enroll: {r.err}")
    end = r.out.splitlines()[-3:]
    t.equal(end[0], line, "the third line from the end, behind the QR code")
    t.check("by telephone or in person" in " ".join(end[1:]), f"and how to pass it on: {end[1:]}")

    def show(*args):
        return t.run(t.bok, "network-code", *args)
    desk.write("both.crt", desk.read("ca.crt") + second.read("ca.crt"))
    r = show(f"{desk.dir}/ca.crt")
    t.equal((r.returncode, r.out.splitlines(), r.err), (0, ['CA:        "example-net", signs', line], ""), "one CA")
    r = show(f"{desk.dir}/both.crt")
    t.equal((r.returncode, r.out.splitlines()[-1]), (0, line), "two CAs: the code of the first one")
    t.check(f'"old-net", code {second.ca.cert.code}, also trusted' in r.out, "and the other one with its own code")
    for args in ((), ("-h",), (f"{desk.dir}/ca.crt", "x"), (f"{desk.dir}/missing",), (f"{desk.dir}/keys",), (f"{desk.dir}/ca.key",), (f"{desk.dir}/out.reply.crt",)):
        r = show(*args)
        t.check(r.returncode == 1 and not r.out and r.err.startswith("bok: "), f"refused: {[a.split('/')[-1] for a in args]}: {r.err!r}")


@test(secs=5, namespace=False)
def existing_certificate(t):
    """-cert: new keys and configuration without a new certificate, and all reasons to refuse one"""
    program(t)
    desk, phone = Desk(t), secret_phone(t, existing=True)
    q = phone.request
    t.need(desk.run(q.text, "-name", "phone", "-check", q.code, out="a.reply").returncode == 0, "the first enrolment")
    crt = desk.read("a.reply.crt")
    desk.write("mine.crt", crt)
    # The record of bok update, the newest one first, and a file with certificates of two phones.
    renewed = desk.ca.issue("phone", q.node, networks=["10.20.30.7/24"], groups=["renewed"]).pem
    desk.write("record.crt", renewed + crt)
    desk.write("two.crt", crt + desk.ca.issue("tablet", os.urandom(32), networks=["10.20.30.8/24"]).pem)
    again = secret_phone(t, node=phone.node, existing=True)
    r = desk.run(again.request.text, "-cert", "mine.crt", "-check", again.request.code, out="b.reply", networks=None)
    t.need(r.returncode == 0, f"-cert: {r.err}")
    t.equal(again.open(desk.read("b.reply")).cert.pem, crt, "the same certificate")
    t.check(not desk.exists("b.reply.crt") and "Certificate:" not in r.out, "no new certificate is written or mentioned")
    t.check("Existing certificate, no new one is signed" in r.err, "the summary says so")

    r = desk.run(again.request.text, "-cert", "record.crt", "-check", again.request.code, out="c.reply", networks=None)
    if t.check(r.returncode == 0, f"-cert with a record of bok update: {r.err!r}"):
        t.equal(again.open(desk.read("c.reply")).cert.pem, renewed, "the first certificate of the record")

    def bad(what, error, *flags, request=again.request, networks=None, cert="mine.crt"):
        desk.refused(what, error, request.text, "-cert", cert, "-check", request.code, *flags, networks=networks)
    for flags in (("-name", "x"), ("-groups", "x"), ("-duration", "1h")):
        bad(f"-cert with {flags[0]}", f"-cert and {flags[0]} exclude each other", *flags)
    bad("-cert with -networks", "-cert and -networks exclude each other", networks="10.20.30.7/24")
    bad("certificates of two phones", ".*more than one certificate", cert="two.crt")
    bad("another node key", "certificate: does not belong to the node key of this request", request=secret_phone(t).request)
    other = Authority()
    desk.write("other.crt", other.issue("phone", q.node, networks=["10.20.30.7/24"]).pem)
    bad("another CA", "certificate: was not issued by the first CA certificate", cert="other.crt")
    now = int(time.time())
    early = Authority(desk.ca.cert.name, desk.ca.seed, now - 86400, desk.ca.cert.not_after)
    desk.write("early-ca.crt", early.cert.pem)
    desk.write("expired.crt", early.issue("phone", q.node, now - 7200, now - 3600, ["10.20.30.7/24"]).pem)
    bad("expired", "certificate: expired", "-ca-crt", "early-ca.crt", cert="expired.crt")
    finger = enroll.parse_cert(2, enroll.from_pem(crt)[0][1]).fingerprint.hex()
    desk.write("blocked.yml", json.dumps(put(base_config(), "pki.blocklist", [finger])))
    bad("on the block list", "certificate: is on the block list of the template", "-template", "blocked.yml")


@test(secs=5, namespace=False)
def qr_code(t):
    """-qr draws a square of half blocks that fits the window, or says why not"""
    program(t)
    desk, phone = Desk(t), secret_phone(t)
    q = phone.request
    desk.write("small.yml", "bok: {}\nstatic_host_map: {\"10.20.30.10\": [\"192.0.2.10:23817\"]}\nlighthouse: {hosts: [10.20.30.10]}\n")
    desk.write("big.yml", desk.template + "# " + "x" * 3000 + "\n")

    def draw(template, columns, rows, out):
        term = Terminal(t, [t.bok, *desk.arguments(q.text, "-qr", "-name", "phone", "-check", q.code, "-template", template, out=out)], desk.dir,
                        size=(columns, rows))
        t.equal(term.end(), 0, f"exit code, also if the code cannot be shown: {term.text[-200:]!r}")
        phone.open(desk.read(out))
        t.outputs.pop()  # the drawing is the reply itself
        return [x for x in re.sub(r"\x1b\[[\d;]*m", "", term.text).replace("\r", "").split("\n") if re.fullmatch("[ \u2580\u2584\u2588]{20,}", x)], term.text
    lines, text = draw("small.yml", 200, 100, "a.reply")
    width = {len(x) for x in lines}
    t.need(len(width) == 1, f"lines of equal width: {width}, {text[-300:]!r}")
    side = width.pop()
    t.note(size=f"{side} x {len(lines)}")
    t.check(abs(len(lines) * 2 - side) <= 1, f"a square: {side} columns, {len(lines)} lines of two modules")
    level, content = qr.decode(qr.from_half_blocks(lines))
    t.equal((level, content), ("M", desk.read("a.reply").strip()), "level and content of the QR code")
    # One column less than level M needs, then one less than level L needs.
    lines, text = draw("small.yml", side - 1, 100, "l.reply")
    t.need(lines, f"level L in a smaller window: {text[-200:]!r}")
    level, content = qr.decode(qr.from_half_blocks(lines))
    t.equal((level, content, len(lines[0]) < side), ("L", desk.read("l.reply").strip(), True), "smaller window")
    lines, text = draw("small.yml", len(lines[0]) - 1, 100, "b.reply")
    t.check(not lines and re.search(r"The reply does not fit into a QR code in this window \(needs \d+ x \d+\), use the file\.", text), f"small window: {text[-200:]!r}")
    lines, text = draw("big.yml", 300, 200, "c.reply")
    t.check(not lines and "The reply is too large for a QR code, use the file." in text, f"large reply: {text[-200:]!r}")
    # Without a terminal there is no limit.
    r = desk.run(q.text, "-qr", "-name", "phone", "-check", q.code, "-template", "small.yml", out="p.reply")
    t.outputs.pop()
    lines = [x for x in re.sub(r"\x1b\[[\d;]*m", "", r.out).split("\n") if re.fullmatch("[ \u2580\u2584\u2588]{20,}", x)]
    t.check(lines and qr.decode(qr.from_half_blocks(lines))[1] == desk.read("p.reply").strip(), "QR code in a pipe")


@test(secs=4, namespace=False)
def readme_command(t):
    """The command in the README, with nothing but the files that it names"""
    program(t)
    desk, phone = Desk(t), secret_phone(t)
    with open(f"{t.root}/README.md") as f:
        section = re.search(r"(?ms)^### Adding a phone$(.*?)(?=^#{2,3} )", f.read())[1]
    command = re.search(r"(?ms)^```\n(bok enroll .*?)\n```$", section)[1]
    desk.write("request.txt", phone.request.text + "\n")
    term = Terminal(t, ["sh", "-c", command.replace("bok", t.bok, 1)], desk.dir)
    term.until(QUESTION)
    term.type(phone.request.code + "\n")
    t.equal(term.end(), 0, f"{command}: exit code, {term.text[-300:]!r}")
    t.equal(phone.open(desk.read("phone.reply")).cert.networks, ["10.20.30.7/24"], "content of the reply")
    t.check(desk.exists("phone.reply.crt"), "the certificate that the README says to keep")


# --- both ends of the product, and real nodes ---

class Network:
    """A lab with a lighthouse, a computer and a phone, whose certificates come from a desk."""

    def __init__(self, t, phones=1):
        program(t)
        host = library(t)
        host.end()
        self.t, self.desk = t, Desk(t, "desk", "example-net")
        self.lab = Lab(t, "LB" + "AC"[:phones], library="AC"[:phones])
        self.phones = [self.lab.nodes[n] for n in "AC"[:phones]]
        self.stored = {}
        self.keys = [self.desk.key]
        for n in (self.lab.L, self.lab.B):
            self.certify(n, [self.desk])
        template = {k: v for k, v in self.phones[0].config.items()}
        self.desk.write("phone.yml", json.dumps(template))
        self.count = 0
        for p in self.phones:
            p.launch()

    def certify(self, node, desks):
        """A certificate for a computer from the first desk, and the CA file with all of them."""
        d, name = desks[0].dir, f"{node.name}-{os.path.basename(desks[0].dir)}"
        if not os.path.exists(f"{d}/{name}.crt"):
            r = self.t.run(self.t.bok_cert, "sign", "-ca-crt", f"{d}/ca.crt", "-ca-key", f"{d}/ca.key", "-name", name, "-networks", f"{node.vpn}/24",
                           "-out-crt", f"{d}/{name}.crt", "-out-key", f"{d}/{name}.key")
            self.t.need(r.returncode == 0, f"bok-cert sign: {r.err}")
        self.t.write(f"{node.name}-ca.crt", "".join(x.read("ca.crt") for x in desks))
        node.config["pki"].update(ca=self.t.path(f"{node.name}-ca.crt"), cert=f"{d}/{name}.crt", key=f"{d}/{name}.key")
        node.keys = self.keys

    def call(self, phone, *args):
        """A function of the library whose result contains secrets by purpose."""
        r = phone.host.call(*args)
        self.t.outputs = [x for x in self.t.outputs if x[1] != r.encode()]
        return json.loads(r)

    def enroll(self, phone, *, desk=None, desks=None, keys=None, flags=(), renew=False, networks=True):
        """The complete procedure for one phone, with its stored CA if it has one."""
        t, desk, stored = self.t, desk or self.desk, self.stored.get(phone.name)
        self.count += 1
        q = self.call(phone, "bok_enroll_request", f"phone {phone.name}", stored["pki"]["key"] if renew else None)
        t.need("request" in q, f"bok_enroll_request: {q}")
        desk.write("cas.crt", "".join(x.read("ca.crt") for x in desks or [desk]))
        desk.write("cas.keys", "".join(k.text + "\n" for k in keys or self.keys), 0o600)
        flags = flags or ("-name", f"phone {phone.name}")
        out = f"{phone.name}{self.count}.reply"
        r = desk.run(q["request"], "-ca-crt", "cas.crt", "-keys", "cas.keys", "-check", q["check"], *flags, out=out, networks=f"{phone.vpn}/24" if networks else None)
        t.need(r.returncode == 0, f"bok enroll: {r.err}")
        a = self.call(phone, "bok_enroll_open", q["state"], desk.read(out), stored["pki"]["ca"] if stored else None)
        t.need("pki" in a, f"bok_enroll_open: {str(a)[:300]}")
        t.equal((a["known"], a["ca_check"]), (bool(stored), desk.ca.cert.code), "known CA, and its code")
        line = f"Code of the network: {a['ca_check']}"
        t.check(line in r.err.splitlines() and line in r.out.splitlines(), "both ends show the same code of the network")
        c = phone.host.check(a["config"], a["keys"], json.dumps(a["pki"]))
        t.need("error" not in c, f"bok_check accepts the result: {c}")
        t.equal(c["networks"], [f"{phone.vpn}/24"], "address of the phone")
        t.add_pem("node key of the phone", a["pki"]["key"])
        self.stored[phone.name] = a
        self.last = out
        return a

    def restart(self, phone):
        """Starts the node of a phone with exactly what the enrolment returned."""
        a = self.stored[phone.name]
        phone.host.call("bok_stop")
        fd, log = phone.tun(), phone.open_log()
        self.t.equal(phone.host.call("bok_start", a["config"], a["keys"], json.dumps(a["pki"]), fd, log), None, f"bok_start of {phone.name}")

    def works(self, what, seconds=20):
        for p in self.phones:
            for n in (self.lab.L, self.lab.B):
                self.t.check(self.lab.connected(p, n, seconds), f"{what}: {p.name} reaches {n.name}")


@test(secs=40)
def complete(t):
    """Request, bok enroll, bok_enroll_open, bok_check, bok_start, and a tunnel. Then every kind of renewal"""
    net = Network(t)
    phone = net.phones[0]
    net.lab.start("LB")
    first = net.enroll(phone)
    net.restart(phone)
    net.works("first enrolment")
    t.equal([p["lighthouse"] for p in phone.peers() if p["vpn_addrs"] == [net.lab.L.vpn]], [True], "the lighthouse of the template")
    a = net.enroll(phone)
    t.check(a["pki"]["key"] != first["pki"]["key"] and a["pki"]["ca"] == first["pki"]["ca"], "renewal with a new node key")
    net.restart(phone)
    net.works("renewal with a new node key")
    b = net.enroll(phone, renew=True)
    t.check(b["pki"]["key"] == a["pki"]["key"], "renewal with the existing node key")
    # New network keys without a new certificate, applied by a reload.
    net.restart(phone)
    new = wire.Key()
    crt = f"{net.last}.crt"
    for keys in ([net.desk.key, new], [new, net.desk.key], [new]):
        net.keys = keys
        for n in (net.lab.L, net.lab.B):
            n.keys = keys
            n.reload()
        c = net.enroll(phone, renew=True, flags=("-cert", crt), networks=False)
        t.equal(c["pki"]["cert"], b["pki"]["cert"], "the certificate stays")
        t.equal(phone.host.call("bok_reload", c["config"], c["keys"], json.dumps(c["pki"])), None, "bok_reload with the reply")
        t.equal([k["fingerprint"] for k in phone.status()["keys"]], [k.fingerprint for k in keys], "keys of the phone")
        net.works("change of the network key", 12)
    # A reply made by the suite, for a request of the library, works with real nodes, too.
    q = net.call(phone, "bok_enroll_request", "phone", None)
    made = reply(Request.parse(q["request"]), net.desk.ca, [new.secret], b["config"], networks=[f"{phone.vpn}/24"])
    net.stored[phone.name] = net.call(phone, "bok_enroll_open", q["state"], made, b["pki"]["ca"])
    net.restart(phone)
    net.works("reply of the suite's own implementation")


@test(secs=50)
def change_ca_nodes(t):
    """The change of the CA by the steps of ARCHITECTURE 7.2: all tunnels work after each step"""
    net = Network(t, 2)
    lab, old, computers = net.lab, net.desk, (net.lab.L, net.lab.B)
    lab.start("LB")
    for p in net.phones:
        net.enroll(p)
        net.restart(p)
    net.works("before")
    new = Desk(t, "new", "example-net")
    new.write("phone.yml", old.read("phone.yml"))

    def computers_get(what, *desks):
        for n in computers:
            net.certify(n, desks)
            n.write()
            t.equal(n.ctl("reload").returncode, 0, f"{what}: reload of {n.name}")
    computers_get("step 1", old, new)
    for i, p in enumerate(net.phones):
        net.enroll(p, desks=[old, new])
        net.restart(p)
        net.works(f"step 1, {i + 1} of the phones")
    computers_get("step 2", new, old)
    net.works("step 2, computers", 30)
    for i, p in enumerate(net.phones):
        net.enroll(p, desk=new, desks=[new, old])
        net.restart(p)
        net.works(f"step 2, {i + 1} of the phones")
    computers_get("step 3", new)
    for i, p in enumerate(net.phones):
        net.enroll(p, desk=new)
        net.restart(p)
        net.works(f"step 3, {i + 1} of the phones")
    t.check(lab.connected(*net.phones), "the phones reach each other")


@test(secs=60)
def lost_phone(t):
    """A lost phone: the block list ends its tunnels for good, and after the change of the key it gets no answer"""
    net = Network(t, 2)
    lab, (lost, kept) = net.lab, net.phones
    computers = (lab.L, lab.B)
    lab.start("LB")
    for p in net.phones:
        net.enroll(p)
        net.restart(p)
    net.works("before")
    finger = enroll.parse_cert(net.desk.ca.cert.version, enroll.from_pem(net.stored[lost.name]["pki"]["cert"])[0][1]).fingerprint.hex()
    printed = t.run(t.bok_cert, "print", "-path", f"{net.desk.dir}/{lost.name}1.reply.crt").out
    t.check(finger in printed, "bok-cert print shows the fingerprint of the stored certificate")
    for n in computers:
        n.config["pki"]["blocklist"] = [finger]
        n.reload()
    blocked = t.wait(lambda: not lost.ping(lab.B, 1, 0.3) and not lost.ping(lab.L, 1, 0.3), 25, "the tunnels are closed")
    t.check(blocked, "the tunnels of the lost phone are closed")
    net.restart(lost)
    t.check(not lab.connected(lost, lab.B, 6) and not lab.connected(lost, lab.L, 6), "and do not return, also not after a restart")
    t.check(lab.connected(kept, lab.B), "the other phone still works")
    # The change of the network key, with two replies for the phone that was kept.
    old, new = net.keys[0], wire.Key()
    template = json.loads(net.desk.read("phone.yml"))
    net.desk.write("phone.yml", json.dumps(put(template, "pki.blocklist", [finger])))

    def computers_get(*keys):
        for n in computers:
            n.keys = list(keys)
            n.reload()
    computers_get(old, new)
    net.enroll(kept, keys=[new, old])
    net.restart(kept)
    t.check(lab.connected(kept, lab.L) and lab.connected(kept, lab.B), "step 2: the phone with the new key first")
    computers_get(new, old)
    t.check(lab.connected(kept, lab.L), "step 3")
    computers_get(new)
    net.enroll(kept, keys=[new])
    net.restart(kept)
    t.check(lab.connected(kept, lab.L) and lab.connected(kept, lab.B), "step 5")
    t.equal([k["fingerprint"] for k in kept.status()["keys"]], [new.fingerprint], "the kept phone knows the new key only")
    net.restart(lost)
    since = time.time()
    t.check(not lost.ping(lab.L, 4, 0.5), "the lost phone")
    asked = lab.capture.select(src=lost.addr, dst=lab.L.addr, since=since)
    answers = lab.capture.select(src=lab.L.addr, dst=lost.addr, since=since)
    t.check(asked, "precondition: it sends packets")
    t.equal(len(answers), 0, "answers of the lighthouse to the old key")


@test(secs=16)
def signature_as_certificate(t):
    """The signature of a reply in a certificate opens no tunnel to a real node"""
    lab = Lab(t, "LA").start()
    t.need(lab.connected(lab.A, lab.L), "precondition: the nodes reach each other")
    ca = Authority.load(f"{t.pki}/ca.crt", f"{t.pki}/ca.key")
    phone = Phone("node-alpha")
    good = ca.issue("node-alpha", phone.request.node, networks=[f"{lab.A.vpn}/24"])
    # The administrator signs these bytes as a reply, and the attacker uses the signature.
    bad = ca.issue("node-alpha", phone.request.node, networks=[f"{lab.A.vpn}/24"], signature=enroll.ed25519_sign(ca.seed, good.signed, b"bok enroll reply 1"))
    t.write("a.key", t.add_pem("node key", phone.node_pem), 0o600)
    for what, cert, works in (("correct certificate of the suite", good, True), ("signature of a reply", bad, False)):
        lab.A.stop()
        t.write("a.crt", cert.pem)
        lab.A.config["pki"].update(cert=t.path("a.crt"), key=t.path("a.key"))
        lab.A.start(wait=False)
        t.equal(lab.connected(lab.A, lab.L, 12 if works else 5), works, f"{what}: tunnel")


@test(secs=8)
def secrets(t):
    """Private keys, states and network keys in wrong places: in no output of library or program"""
    host = library(t)
    program(t)
    desk, phone = Desk(t), secret_phone(t)
    q = phone.request
    state = phone.state
    t.secrets.update({f"state from {i}": state[i:i + 14].encode() for i in range(10, 90, 4)})
    pem = t.add_pem("node key", phone.node_pem)
    good = reply(q, desk.ca, [desk.key.secret], CONFIG)
    for secret in (state, pem, desk.key.text, desk.read("ca.key")):
        for a in ((secret, good, None), (state, secret, None), (state, good, secret), (secret, secret, secret), (state[:-4], good, None)):
            open_reply(host, *a)
        for a in ((secret[:60], None), (secret, None), ("phone", secret + "x")):
            r = host.call("bok_enroll_request", *a)
            if '"state"' in r:  # a valid name or key, and the result is a secret by purpose
                t.outputs.pop()
        for flags in (("-name", secret), ("-check", secret), ("-groups", secret), ("-duration", secret), ("-out", f"none/{secret[:20]}"), ("-template", "s"), ("-keys", "s"),
                      ("-ca-crt", "s"), ("-ca-key", "s"), ("-cert", "s"), ("-networks", secret)):
            desk.write("s", secret, 0o600)
            desk.run(q.text, "-name", "phone", *flags)
        desk.run(secret, "-name", "phone", "-check", q.code)
        t.run(t.bok, "enroll", secret, cwd=desk.dir)
    # A correct run, and names that would change the terminal.
    r = desk.run(q.text, "-name", "phone", "-check", q.code, out="ok.reply")
    t.check(r.returncode == 0, f"precondition: a correct run: {r.err}")
    evil = Desk(t, "evil", "a\x1b[2Jb\u202ec")
    r = evil.run(q.text, "-name", "phone", "-check", q.code)
    t.check("\x1b" not in r.err and "\u202e" not in r.err and "a\ufffd[2Jb\ufffdc" in r.err, f"name of a CA with control characters: {r.err[:300]!r}")
