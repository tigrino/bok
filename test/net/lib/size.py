"""The size of the first packets of a connection and the warning about it, written from the sections 16.4 and 16.5
of doc/DESIGN.md alone."""
import json

import enroll

EVERYWHERE, PIECES, RECEIVE = 1232, 1452, 9001
KEY = {0: 32, 1: 65}  # length of a public key: Curve25519, P256


def v(number):
    """Bytes of a number as a varint of Protocol Buffers."""
    return max(1, (number.bit_length() + 6) // 7)


def _field(length):
    """A field of Protocol Buffers with this content: its number, the length, and the content."""
    return 1 + v(length) + length


def handshake_length(c):
    """H, the length of a certificate as it is sent: without its public key, and in version 2 without the curve as well."""
    if c.version == 2:
        parts = [enroll.der(tag, content) for tag, content in enroll._der_items(next(enroll._der_items(c.raw))[1]) if tag not in (0x81, 0x82)]
        return len(enroll.der(0x30, b"".join(parts)))
    details = len(c.signed) - _field(len(c.public))
    return _field(details) + _field(len(c.signature))


def lengths(h, curve=0):
    """The longest datagrams with a certificate of this length: message 1 and 2, on the direct way and through a relay."""
    d1 = 1 + v(h) + h + 6 + 10 + 2
    d2 = d1 + 6
    m1 = 16 + 2 * KEY[curve] + _field(d1)
    m2 = 16 + 2 * KEY[curve] + 16 + _field(d2) + 16
    return {(1, "direct"): m1 + 52, (2, "direct"): m2 + 52, (1, "relayed"): m1 + 84, (2, "relayed"): m2 + 84}


def size(c):
    """S, for the warning."""
    return lengths(handshake_length(c), c.curve)[2, "relayed"]


def warning(c):
    """The text for a certificate, or None."""
    s = size(c)
    if s <= EVERYWHERE:
        return None
    effect = "Some lines take only 1232, and there this node may not connect."
    if s > PIECES:
        effect = "Above 1452 they can be sent in pieces, and where these are dropped, this node never connects."
    if s > RECEIVE:
        effect = "Nodes with default settings receive at most 9001, so this node may not connect to any of them."
    return (f"the certificate {json.dumps(c.name)} is large (groups: {len(c.groups)}, networks: {len(c.networks) + len(c.unsafe)}). The first packets of a connection have up to {s} bytes. "
            f"{effect} Use fewer or shorter groups, or fewer networks.")


def fit(target, make, measure=size):
    """A certificate with exactly this size. make gets the length of one group and signs a certificate with it."""
    n = 100
    for _ in range(8):
        c = make(n)
        if measure(c) == target:
            return c
        n += target - measure(c)
    raise RuntimeError(f"no certificate with a size of {target}")
