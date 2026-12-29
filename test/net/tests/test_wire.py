"""The suite's own codec against the published vectors. Without this, nothing else counts."""
import base64
import os

from harness import test
from wire import (Key, canonical, decode, dest_hash, hchacha20, header, is_tunnel_data, parse_key,
                  xopen, xseal)

SECRET = bytes(range(32))
DATA = bytes.fromhex("11000000010203040000000000000005") + bytes(range(0x40, 0x60))
RELAYED = bytes.fromhex("110100000a0b0c0d0102030405060708") + DATA + bytes(range(0xE0, 0xF0))


@test(secs=1, namespace=False)
def vectors(t):
    """All values of DESIGN 2.7, and the published HChaCha20 vector"""
    k = Key(SECRET)
    t.equal(hchacha20(SECRET, bytes.fromhex("000000090000004a0000000031415927")).hex(),
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", "HChaCha20")
    t.equal(k.text, "bok1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "key text")
    t.equal(k.outer.hex(), "21a87130091183e90017a0103cb22ebf4f9b76b061c072696e1b137843c20ea2", "K_outer")
    t.equal(k.inner.hex(), "e223b0f237526c47c396bb524ca6e210d5a84fcf23ffb7640d4b5c1c5891d7af", "K_inner")
    t.equal(k.seal_key.hex(), "cf8cd282c1022bd7c32b5d2fd97ea205fc1570fbe381f524a6c83b4f2821b64c", "K_seal")
    t.equal(k.fingerprint, "cc00c3b29479", "fingerprint")
    t.equal(k.mask(DATA).hex(), "4d7c9c26bf7accf04519079c8154d4b0" + DATA[16:].hex(), "masked data")
    t.equal(k.mask(RELAYED).hex(),
            "c9b55ba6cc5ff2a93c78165d82a0b60daa3e4982319c83eb9d9e2895da14d71f"
            "bcc0c202329815e5d3ab8fd159e49f96223389f419bd5fbd2224b790a06116fb"
            "e3f77f3d1001333d0df4882b183d543d", "masked relayed data")
    for addr, port, want in (("203.0.113.10", 23817, "fe69ae0c"), ("::ffff:203.0.113.10", 23817, "fe69ae0c"),
                             ("64:ff9b::cb00:710a", 23817, "fe69ae0c"), ("203.0.113.10", 1, "fa0a4320"),
                             ("2001:db8::10", 23817, "9c8b8a6f")):
        t.equal(f"{dest_hash(addr, port):08x}", want, f"destination {addr} {port}")
    packet = bytes.fromhex("100000000000000000000000000000018081828384858687")
    t.equal(k.seal(packet, dest_hash("203.0.113.10", 23817), 1767225600, padding=9,
                   nonce=bytes(range(0xA0, 0xB8))).hex(),
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
            "5295bcce88a74afa07feb84e3136385a589329459afda281851eee470653302f"
            "410227726c99ac067785220f16bd18470dc2902f0c399f6a50553a0a3f", "sealed packet")
    t.equal(k.seal(b"", dest_hash("2001:db8::10", 23817), 1767225600, kind=2, padding=12,
                   nonce=bytes(range(0xC0, 0xD8))).hex(),
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
            "334b9385168781c3d9dfd962d0d5a0116757d5a5cb6383b7a6cdf8f82bef856dd755c8dc29a6ef2d", "decoy")


@test(secs=2, namespace=False)
def codec(t):
    """Round trips, and every kind of damage makes the suite's decoder refuse"""
    k, other = Key(SECRET), Key()
    for n in (32, 33, 63, 64, 65, 1332, 9001):
        p = DATA[:16] + os.urandom(n - 16)
        t.equal(decode(k.mask(p), [k]).plain, p, f"data, {n} bytes")
        t.equal(decode(k.mask(p), [other]), None, f"data with another key, {n} bytes")
    for n in (64, 65, 1364):
        p = RELAYED[:32] + os.urandom(n - 32)
        d = decode(k.mask(p), [other, k])
        t.equal((d.form, d.plain, d.key), ("relayed", p, k), f"relayed, {n} bytes")
    for n in (16, 300, 1500):
        p = header(0, counter=1) + os.urandom(n - 16)
        d = decode(k.seal(p, 7, 9, padding=20), [k])
        t.equal((d.form, d.plain, d.dest, d.time, len(d.padding)), ("packet", p, 7, 9, 20), f"sealed, {n} bytes")
    sealed = k.seal(header(0, counter=1), 1, 2, padding=5)
    for bit in range(len(sealed) * 8):
        bad = bytearray(sealed)
        bad[bit // 8] ^= 1 << bit % 8
        if decode(bytes(bad), [k]):
            t.check(False, f"sealed datagram with changed bit {bit} was accepted")
    for name, d in (("reserved", k.seal(DATA, 1, 2, reserved=1)), ("kind 0", k.seal(DATA, 1, 2, kind=0)),
                    ("kind 3", k.seal(DATA, 1, 2, kind=3)), ("short packet", k.seal(DATA[:15], 1, 2)),
                    ("length", k.seal(DATA, 1, 2, length=len(DATA) + 1)), ("decoy with packet", k.seal(DATA, 1, 2, kind=2)),
                    ("short", sealed[:51]), ("masked, short", k.mask(DATA[:16] + b"x" * 15)),
                    ("masked handshake", k.mask(header(0, counter=1) + bytes(50))),
                    ("relayed handshake", k.mask(RELAYED[:16] + header(0, counter=1) + bytes(50))),
                    ("relayed, short", k.mask(RELAYED[:63]))):
        t.equal(decode(d, [k]), None, name)
    t.equal([is_tunnel_data(x) for x in (DATA, DATA[:31], RELAYED, RELAYED[:63], RELAYED[:16] * 5)],
            [True, False, True, False, False], "class of a packet")
    aead = xseal(SECRET, bytes(24), b"text")
    t.equal((xopen(SECRET, bytes(24), aead), xopen(SECRET, bytes(23) + b"1", aead)), (b"text", None), "XChaCha20-Poly1305")


@test(secs=1, namespace=False)
def key_text(t):
    """The strict key parser of the suite itself, which judges the output of keygen"""
    good = Key(SECRET).text
    t.equal(parse_key(good), SECRET, "a valid key")
    loose = good[:-2] + "9="  # the same 32 bytes, but unused bits that are not zero
    t.equal(base64.b64decode(loose[5:]), SECRET, "precondition: a loose decoder accepts this text")
    for bad in (loose, good[:-1], good + "=", good[1:], "bok2" + good[4:], good.replace("A", "-"), good + "\n", ""):
        t.equal(parse_key(bad), None, repr(bad[:4]) + " and " + str(len(bad)) + " characters")
    t.equal(str(canonical("::ffff:192.0.2.1")), "192.0.2.1", "mapped address")
