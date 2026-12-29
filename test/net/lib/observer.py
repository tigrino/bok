"""Judges captured traffic: as a stranger without the key, and as a strict reader with it."""
import collections
import math
import random

import wire
from lab import CERTS

SIGMA = 6.0  # accidental failure of one run: below 1 in a million over all bits
KS_LIMIT = 2.7  # the same for a Kolmogorov-Smirnov test


# --- without the key ---

def looks_like_nebula(b):
    return len(b) >= 16 and 0x10 <= b[0] <= 0x16 and b[1] in (0, 1, 3) and b[2:4] == b"\0\0"


def repeated_blocks(packets):
    """How many datagrams share 16 bytes with an earlier one, at any distance.

    Aligned blocks of all datagrams are collected, and then every window is looked up.
    This finds each common run of 31 bytes, and shorter ones at equal offsets.
    """
    first = {}
    for n, b in enumerate(packets):
        for i in range(0, len(b) - 15, 16):
            first.setdefault(b[i:i + 16], n)
    return sum(any(first.get(b[i:i + 16], n) < n for i in range(len(b) - 15))
               for n, b in enumerate(packets))


def bit_bias(packets, size=52):
    """The largest deviation of any bit from even distribution, in standard deviations."""
    chosen = [b[:size] for b in packets if len(b) >= size]
    if len(chosen) < 100:
        return 0.0
    ones = [0] * (size * 8)
    for b in chosen:
        v = int.from_bytes(b, "big")
        for i in range(size * 8):
            ones[i] += v >> i & 1
    return max(abs(o - len(chosen) / 2) for o in ones) / math.sqrt(len(chosen) / 4)


def stranger(packets):
    """What somebody without the key can recognise. Nothing should be left."""
    packets = [p.data for p in packets]
    names = [n.encode() for n in (*CERTS.values(), "example-authority", "group-one")]
    return {
        "nebula header": sum(map(looks_like_nebula, packets)),
        "inner nebula header": sum(looks_like_nebula(b[16:]) for b in packets),
        "certificate name": sum(any(n in b for n in names) for b in packets),
        "shorter than 52 bytes": sum(len(b) < 52 for b in packets),
        "identical datagram": len(packets) - len(set(packets)),
        "repeated block": repeated_blocks(packets),
        "biased bits": int(bit_bias(packets) > SIGMA),
    }


def check_stranger(t, packets, minimum):
    t.need(len(packets) >= minimum, f"at least {minimum} datagrams captured, got {len(packets)}")
    for what, n in stranger(packets).items():
        t.equal(n, 0, f"datagrams with a mark visible without the key, {what}")


# --- distributions ---

def ks_uniform(values):
    """Kolmogorov-Smirnov statistic times sqrt(n). values are pairs (drawn, largest possible)."""
    # A random fraction makes the discrete values continuous without changing the question.
    rng = random.Random(1)
    u = sorted((v + rng.random()) / (m + 1) for v, m in values)
    n = len(u)
    return max(max((i + 1) / n - x, x - i / n) for i, x in enumerate(u)) * math.sqrt(n) if n else 0.0


def chi_square(counts, expected):
    return sum((c - expected) ** 2 / expected for c in counts)


# --- with the key ---

class Settings:
    """The options in section 4.2 that show on the wire."""

    def __init__(self, bok=None):
        bok = bok or {}
        junk = bok.get("junk", {})
        self.max_datagram = bok.get("max_datagram", 1232)
        self.padding_max = bok.get("padding_max", 512)
        self.count = (junk.get("count_min", 2), junk.get("count_max", 5))
        self.size = (junk.get("size_min", 64), junk.get("size_max", 512))


def possible_padding(packet, s):
    return max(0, min(s.padding_max, s.max_datagram - wire.OVERHEAD - len(packet)))


def check_datagrams(t, lab, packets, keys=None, settings=None, tolerance=2):
    """Every rule of DESIGN 2 that a single datagram must follow. Returns the decoded ones."""
    settings = settings or Settings()
    offsets = {n.addr: n.offset or 0 for n in lab.nodes.values()}
    problems, out, nonces = collections.Counter(), [], set()
    for p in packets:
        d = wire.decode(p.data, keys or [lab.key])
        if d is None:
            problems[f"does not decode, {len(p.data)} bytes from {p.src} to {p.dst}"] += 1
            continue
        out.append((p, d))
        if not d.sealed:
            continue
        name = d.describe()
        if d.nonce[:16] in nonces:
            problems["repeated nonce"] += 1
        nonces.add(d.nonce[:16])
        if d.dest != wire.dest_hash(p.dst, p.dport):
            problems[f"wrong destination in a {name}"] += 1
        off = d.time - (p.time + offsets.get(p.src, 0))
        if not -tolerance - 1 < off < tolerance:
            problems[f"time in a {name} is wrong by {off:.0f} s"] += 1
        if d.padding.strip(b"\0"):
            problems[f"padding of a {name} is not zero"] += 1
        if d.form == "decoy":
            if not settings.size[0] <= len(p.data) <= settings.size[1]:
                problems[f"decoy of {len(p.data)} bytes"] += 1
            continue
        if wire.is_tunnel_data(d.plain):
            problems["tunnel data was sealed, it must be masked"] += 1
        if len(d.padding) > possible_padding(d.plain, settings):
            problems[f"{len(d.padding)} bytes of padding for a packet of {len(d.plain)}"] += 1
        if d.plain[0] >> 4 != 1 or d.plain[2:4] != b"\0\0":
            problems[f"no Nebula packet inside: {d.plain[:4].hex()}"] += 1
    for what, n in problems.items():
        t.check(False, f"{n} of {len(packets)} datagrams: {what}")
    t.check(packets, "datagrams were captured")
    return out


def check_padding(t, decoded, settings=None, minimum=100):
    """Section 2.6: padding is evenly distributed from 0 to the limit."""
    settings = settings or Settings()
    draws = [(len(d.padding), possible_padding(d.plain, settings)) for _, d in decoded if d.form == "packet"]
    draws = [x for x in draws if x[1] > 0]
    if t.check(len(draws) >= minimum, f"at least {minimum} padded packets, got {len(draws)}"):
        ks = ks_uniform(draws)
        t.note(padded=len(draws), padding_ks=round(ks, 2))
        t.check(ks < KS_LIMIT, f"padding is not evenly distributed, statistic {ks:.2f}")


def check_decoy_sizes(t, decoded, settings=None, minimum=100):
    lo, hi = (settings or Settings()).size
    sizes = [len(p.data) for p, d in decoded if d.form == "decoy"]
    if t.check(len(sizes) >= minimum, f"at least {minimum} decoys, got {len(sizes)}"):
        ks = ks_uniform([(s - lo, hi - lo) for s in sizes])
        t.note(decoys=len(sizes), decoy_ks=round(ks, 2))
        t.check(ks < KS_LIMIT, f"decoy sizes are not evenly distributed, statistic {ks:.2f}")


def bursts(decoded, src, dst):
    """For each handshake 1 of a flow: its time and the number of decoys directly before it."""
    out, run = [], 0
    for p, d in decoded:
        if p.src != src or p.dst != dst:
            continue
        if d.form == "decoy":
            run += 1
            continue
        if d.is_handshake1:
            out.append((p.time, run))
        run = 0
    return out


def check_bursts(t, decoded, src, dst, settings=None):
    """Section 3.8: junk before handshake 1 after 30 quiet seconds, and at no other time.

    Only for flows without punches, which are decoys as well.
    """
    lo, hi = (settings or Settings()).count
    counts, last = [], None
    for when, n in bursts(decoded, src, dst):
        quiet = when - last if last else 1e9
        last = when
        if quiet > 30.5:
            t.check(lo <= n <= hi, f"{n} decoys before a first handshake to {dst}, allowed are {lo} to {hi}")
            counts.append(n)
        elif quiet < 29.5:
            t.check(n == 0, f"{n} decoys before a repeated handshake to {dst} after {quiet:.1f} s")
    return counts


def check_retransmissions(t, decoded, minimum=1):
    """Copies of the same Nebula packet must have nothing in common on the wire."""
    groups = collections.defaultdict(list)
    for p, d in decoded:
        if d.form == "packet":
            groups[d.plain].append(p)
    groups = [g for g in groups.values() if len(g) > 1]
    t.check(len(groups) >= minimum, f"at least {minimum} packets were sent repeatedly, got {len(groups)}")
    shared = sum(repeated_blocks([p.data for p in g]) for g in groups)
    t.equal(shared, 0, "copies of a packet that share a block with another copy")
    same = sum(len(g) >= 5 and len({len(p.data) for p in g}) == 1 for g in groups)
    t.equal(same, 0, "packets whose copies all have the same size")


def kinds(decoded):
    """How often each kind of packet occurred, also inside relay packets."""
    c = collections.Counter()
    for _, d in decoded:
        if d.form == "packet" and d.plain[:2] == b"\x11\x01" and len(d.plain) >= 48:
            inner = d.plain[16] & 15
            c["relayed " + (wire.TYPE_NAMES[inner] if inner < 7 else "unknown")] += 1
        elif d.is_handshake1:
            c["handshake1"] += 1
        elif d.form == "packet" and d.type == wire.HANDSHAKE:
            c["handshake2"] += 1
        else:
            c[d.describe()] += 1
    return c
