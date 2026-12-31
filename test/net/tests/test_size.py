"""Large certificates (DESIGN 16.4 to 16.6): the size of the first packets, calculated a second time in lib/size.py,
the warning in every place, what bok-cert refuses, and the limits in real networks."""
import bisect
import json
import os
import re
import stat
import subprocess
import time

import enroll
import names
import size
import wire
from enroll import Authority
from harness import test
from lab import HOSTS, PORT, Lab
from library import Host, base_config, put
from names import DAY
from size import warning
from test_enroll import Phone
from test_invite import Office
from test_reload import yaml_head

CA = Authority("example-net", start=int(time.time()) - 400 * DAY)
TARGETS = (1232, 1233, 1452, 1453, 9001, 9002)
SIXTY = [f"group-{i:04}" for i in range(60)]
MANY = ["10.20.30.7/24", *(f"2001:db8:{i}::7/64" for i in range(59))]  # 60 networks


def make(groups=(), networks=("10.20.30.7/24",), name="node-a", version=2, node=None, unsafe=(), days=(-10, 200), ca=CA):
    """A certificate for the private key node, which can be missing."""
    public, (start, end) = enroll.x25519(node) if node else os.urandom(32), (int(time.time() + d * DAY) for d in days)
    if version == 1:
        return names.issue_v1(ca, name, public, start, end, networks, groups)
    return ca.issue(name, public, start, end, networks, groups, unsafe=unsafe)


def sized(target, node=None, measure=size.size, **options):
    """A certificate with one long group, so that S, or another measure, has exactly this value."""
    return size.fit(target, lambda n: make(["g" * n], node=node, **options), measure)


def cases(node):
    """The certificates for which every place must behave as the document says."""
    yield from ((f"S {s}", sized(s, node)) for s in TARGETS)
    yield "no groups", make(node=node)
    yield "one group of 900 characters", make(["g" * 900], node=node)
    yield "one group and 60 networks", make(["phones"], MANY, node=node)
    yield "3 networks and 40 unsafe ones", make(SIXTY[:20], MANY[:3], node=node, unsafe=[f"2001:db8:{100 + i}::/64" for i in range(40)])


def logged(text, pattern="is large"):
    """The messages of all log lines with this level that contain a text, without the quotes of the log."""
    found = re.findall(r'level=WARN msg=("(?:[^"\\]|\\.)*")', text)
    return [m for m in map(json.loads, found) if re.search(pattern, m)]


def pem_key(t, node):
    return t.add_pem("node key", enroll.to_pem("NEBULA X25519 PRIVATE KEY", node))


# --- the calculation, section 16.4 ---

# The first table in section 16.9: curve, version, content, H, message 1 direct, message 2 direct, S.
TABLE = [(0, 1, "none", 136, 292, 330, 362), (0, 1, 60, 857, 1013, 1051, 1083), (0, 1, 95, 1277, 1433, 1471, 1503), (0, 1, 650, 7937, 8093, 8131, 8163), (0, 1, "long", 949, 1105, 1143, 1175),
         (0, 1, "networks", 229, 385, 423, 455), (0, 2, "none", 137, 293, 331, 363), (0, 2, 60, 864, 1020, 1058, 1090), (0, 2, 95, 1284, 1440, 1478, 1510), (0, 2, 650, 7944, 8100, 8138, 8170),
         (0, 2, "long", 956, 1112, 1150, 1182), (0, 2, "networks", 600, 756, 794, 826), (1, 1, 60, 867, 1089, 1126, 1159), (1, 1, 95, 1286, 1509, 1547, 1578), (1, 2, 60, 870, 1093, 1131, 1163),
         (1, 2, 95, 1290, 1513, 1551, 1583), (1, 2, 650, 7950, 8173, 8211, 8242)]


@test(secs=2, namespace=False)
def own_checks(t):
    """The suite's own calculation: the table of the document, the short form, the greatest numbers of groups, and the three texts"""
    for curve, version, content, h, one, two, s in TABLE:
        got = size.lengths(h, curve)
        got = got[1, "direct"], got[2, "direct"], got[2, "relayed"]
        # With P256, both ends have other signatures, so the columns of one row can belong to an H that differs by 1.
        t.check(all(abs(a - b) <= curve for a, b in zip(got, (one, two, s))), f"curve {curve}, version {version}, {content}: H {h}: expected {one}, {two}, {s}, got {got}")
    t.equal({size.lengths(h)[2, "relayed"] - h for h in range(128, 16357)}, {226}, "S for Curve25519")
    t.equal({size.lengths(h, 1)[2, "relayed"] - h for h in range(128, 16357)}, {292}, "S for P256")
    for length, limits in ((5, (122, 154, 1232)), (10, (71, 89, 719)), (20, (39, 49, 392))):
        for limit, count in zip((1232, 1452, 9001), limits):
            fits = [size.size(make([f"{i:0{length}}" for i in range(n)], name="node-abcdefg")) <= limit for n in (count, count + 1)]
            t.equal(fits, [True, False], f"{count} and {count + 1} groups of {length} characters in {limit} bytes")
    texts = [warning(sized(s)) for s in TARGETS]
    t.equal([x and (x.count("Some lines take only 1232"), x.count("Above 1452"), x.count("at most 9001")) for x in texts], [None, (1, 0, 0), (1, 0, 0), (0, 1, 0), (0, 1, 0), (0, 0, 1)], "which text")
    t.check(all(f"up to {s} bytes" in x for s, x in zip(TARGETS[1:], texts[1:])), "the size in the text")
    # How the tests of bok invite and bok enroll find a text that a terminal breaks after 40 or 160 characters.
    for width in (40, 160):
        shown = "\n".join("Warning: listen.port 4242\nWarning: X\nGroups:    none".replace("X", texts[2]).splitlines())
        broken = "\n".join("\n           ".join(x[i:i + width] for i in range(0, len(x), width)) for x in shown.splitlines())
        t.equal(unwrapped_warnings(broken), size_only(texts[2]), f"a text in lines of {width} characters")
    t.equal([unwrapped_warnings(x) for x in ("", "Warning: another one", texts[1])], [[]] * 3, "no such warning")


class Signer:
    """A directory with a CA of bok-cert. binary can be another version of bok-cert."""

    def __init__(self, t, curve="25519", version=2, name="signer"):
        self.t, self.dir, self.count = t, t.path(name), 0
        os.makedirs(self.dir)
        r = t.run(t.bok_cert, "ca", "-name", "example-net", "-curve", curve, "-version", str(version), "-duration", "9000h", cwd=self.dir)
        t.need(r.returncode == 0, f"bok-cert ca: {r.err}")

    def sign(self, name, *flags, groups=(), networks=("10.20.30.7/24",), binary=None, version=2, files=True, input=None):
        """Runs bok-cert sign. Returns the result, with the certificate if there is one."""
        self.count += 1
        out = [] if not files else ["-out-crt", f"{self.count}.crt", "-out-key", f"{self.count}.key"]
        before = set(os.listdir(self.dir))
        r = self.t.run(binary or self.t.bok_cert, "sign", "-name", name, "-version", str(version), "-networks", ",".join(networks), *(["-groups", ",".join(groups)] if groups else []), *out, *flags,
                       cwd=self.dir, input=input or b"")
        r.new = sorted(set(os.listdir(self.dir)) - before)
        path = f"{self.dir}/{self.count}.crt"
        r.cert = None
        if files and os.path.exists(path):
            with open(path) as f:
                r.cert = read_pem(f.read())
        return r


def read_pem(text):
    label, raw = next(x for x in enroll.from_pem(text) if "CERTIFICATE" in x[0])
    return enroll.parse_cert(2 if label.endswith("V2") else 1, raw)


@test(secs=5, namespace=False)
def table(t):
    """Certificates made by bok-cert sign for each row of the table: H, and with it S, are those of the document"""
    more = [f"2001:db8:{i:x}::1/64" for i in range(20)]
    unsafe = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    contents = {"none": {}, 60: {"groups": SIXTY}, 95: {"groups": [f"group-{i:04}" for i in range(95)]}, 650: {"groups": [f"group-{i:04}" for i in range(650)]}, "long": {"groups": [c * 200 for c in "abcd"]}}
    signers = {0: Signer(t), 1: Signer(t, "P256", name="p256")}
    for curve, version, content, h, _, _, s in TABLE:
        flags, options = (), contents.get(content)
        if content == "networks":
            flags = ("-unsafe-networks", ",".join(unsafe[:2] if version == 2 else unsafe))
            options = {"groups": SIXTY[:5], "networks": ["10.20.30.1/24", *(more if version == 2 else [])]}
        r = signers[curve].sign("nodeA.bok", *flags, version=version, **options)
        t.need(r.returncode == 0 and r.cert, f"bok-cert sign: {r.err}")
        t.equal((r.cert.version, r.cert.curve), (version, curve), "version and curve")
        got = size.handshake_length(r.cert), size.size(r.cert)
        # A signature with P256 is another one each time and has 70 to 72 bytes, rarely less.
        t.check(all(abs(a - b) <= 3 * curve for a, b in zip(got, (h, s))), f"curve {curve}, version {version}, {content}: expected H {h} and S {s}, got {got}")


# --- bok-cert sign, section 16.6 ---

@test(secs=5, namespace=False)
def sign(t):
    """bok-cert sign: the text on stderr for every size, both versions and curves, and exit code, files and stdout as before"""
    s = Signer(t)

    def run(what, want, **options):
        r = s.sign("node-a", **options)
        t.equal((r.returncode, r.out), (0, ""), f"{what}: exit code and stdout, {r.err[:200]!r}")
        t.equal(r.new, [f"{s.count}.crt", f"{s.count}.key"], f"{what}: files")
        t.equal([stat.S_IMODE(os.stat(f"{s.dir}/{x}").st_mode) for x in r.new], [0o600, 0o600], f"{what}: modes")
        t.need(r.cert, f"{what}: the certificate")
        if want:
            t.equal(size.size(r.cert), want, f"{what}: precondition: S")
        text = warning(r.cert)
        t.equal(r.err, f"Warning: {text}\n" if text else "", f"{what}: stderr")
    base = size.size(s.sign("node-a", groups=["g" * 300]).cert) - 300
    for target in TARGETS:
        run(f"S {target}", target, groups=["g" * (target - base)])
    run("no groups", None)
    run("one group of 900 characters", None, groups=["g" * 900])
    run("one group and 60 networks", None, groups=["phones"], networks=MANY)
    run("version 1", None, groups=[f"group-{i:04}" for i in range(95)], version=1)
    p256 = Signer(t, "P256", name="p256")
    for version in (1, 2):
        r = p256.sign("node-a", groups=[f"group-{i:04}" for i in range(95)], version=version)
        t.equal((r.returncode, r.err), (0, f"Warning: {warning(r.cert)}\n"), f"P256, version {version}")
    r = s.sign("gr\u00f6\u00dfe \"x\"", groups=["g" * 1500])
    t.check('certificate "gr\\u00f6\\u00dfe \\"x\\"" is large' in r.err and r.returncode == 0, f"a name outside ASCII, with quotes: {r.err[:120]!r}")
    # On stdout, and for an existing key.
    r = s.sign("node-a", "-out-crt", "-", "-out-key", "out.key", groups=["g" * 1500], files=False)
    c = read_pem(r.out)
    t.equal((r.returncode, r.err, r.new), (0, f"Warning: {warning(c)}\n", ["out.key"]), "-out-crt -: stderr and files")
    t.equal(r.out, c.pem, "-out-crt -: stdout contains only the certificate")
    t.run(t.bok_cert, "keygen", "-out-key", "pair.key", "-out-pub", "pair.pub", cwd=s.dir)
    r = s.sign("node-a", "-in-pub", "pair.pub", "-out-crt", "in.crt", groups=["g" * 1500], files=False)
    with open(f"{s.dir}/in.crt") as f:
        c = read_pem(f.read())
    t.equal((r.returncode, r.out, r.err, r.new), (0, "", f"Warning: {warning(c)}\n", ["in.crt"]), "-in-pub")
    # The other commands say nothing.
    r = t.run(t.bok_cert, "ca", "-name", "example-net", "-groups", "g" * 3000, "-out-crt", "big-ca.crt", "-out-key", "big-ca.key", cwd=s.dir)
    t.equal((r.returncode, r.err), (0, ""), "bok-cert ca with a large certificate")
    for args in (("print", "-path", "in.crt"), ("verify", "-ca", "ca.crt", "-crt", "in.crt")):
        r = t.run(t.bok_cert, *args, cwd=s.dir)
        t.equal((r.returncode, r.err), (0, ""), f"bok-cert {args[0]} of a large certificate")


@test(secs=4, namespace=False)
def sign_unreadable(t):
    """bok-cert sign above 65536 bytes: version 2 ends with 1 and writes nothing, version 1 writes both files, with the warning, up to 131072 bytes of PEM text"""
    s = Signer(t)
    groups = [f"group-{i:05}" for i in range(5400)]  # 70 KB
    refused = "Error: refusing to write a certificate that nobody can read, probably because it is too large: bad wire format\n"
    t.run(t.bok_cert, "keygen", "-out-key", "pair.key", "-out-pub", "pair.pub", cwd=s.dir)
    for what, flags in (("files", ("-out-crt", "a.crt", "-out-key", "a.key")), ("-out-crt -", ("-out-crt", "-", "-out-key", "b.key")), ("-in-pub", ("-in-pub", "pair.pub", "-out-crt", "c.crt")),
                        ("the names by default", ()), ("-out-qr", ("-out-crt", "d.crt", "-out-key", "d.key", "-out-qr", "d.png"))):
        r = s.sign("node-a", *flags, groups=groups, files=False)
        t.equal((r.returncode, r.out, r.new), (1, "", []), f"version 2, {what}: exit code, stdout and new files")
        t.equal(r.err, refused, f"version 2, {what}: stderr")
    r = s.sign("node-a", groups=groups, version=1)
    t.need(r.returncode == 0 and r.cert, f"version 1: {r.err[:300]}")
    t.check(len(r.cert.raw) > 65536 and r.new == [f"{s.count}.crt", f"{s.count}.key"], "version 1: both files")
    t.equal(r.err, f"Warning: {warning(r.cert)}\n", "version 1: stderr")
    r = t.run(t.bok_cert, "print", "-path", f"{s.count}.crt", cwd=s.dir)
    t.check(r.returncode == 0 and "group-05399" in r.out, "it can be read")
    # A node reads at most 131072 bytes of PEM text, which version 1 can reach.
    t.write("keys", t.add_key(wire.Key()).text + "\n")

    def length(n):
        return len(names.issue_v1(CA, "node-a", bytes(32), CA.cert.not_before, CA.cert.not_after, ["10.20.30.7/24"], ["g" * n]).pem)
    first = bisect.bisect_right(range(110000), 131072, 70000, key=length)   # the shortest group that is too long
    for n, code in ((first - 1, 0), (first, 1)):
        r, what = s.sign("node-a", groups=["g" * n], version=1), f"version 1 with {length(n)} bytes of PEM text"
        t.equal((r.returncode, r.new), (code, [] if code else [f"{s.count}.crt", f"{s.count}.key"]), f"{what}: exit code and files, {r.err[-90:]!r}")
        if code:
            t.equal(r.err, refused.replace("bad wire format", "bufio.Scanner: token too long"), f"{what}: stderr")
        else:
            with open(f"{s.dir}/{s.count}.crt") as f:
                t.equal(len(f.read()), length(n), f"{what}: precondition: its length")
            config = {**base_config(), "tun": {"disabled": True}, "bok": {"key_file": t.path("keys")},
                      "pki": {"ca": f"{s.dir}/ca.crt", "cert": f"{s.dir}/{s.count}.crt", "key": f"{s.dir}/{s.count}.key"}}
            r = tested(t, config)
            t.equal(r.returncode, 0, f"{what}: bok -test loads it: {r.out[-200:]}")
    # The largest of version 2 that can be read is still written: 65535 bytes or a little less.
    readable = [f"group-{i:05}" for i in range(4990)]
    r = s.sign("node-a", groups=readable)
    t.check(r.returncode == 0 and r.cert and 60000 < len(r.cert.raw) < 65536 and "is large" in r.err, f"version 2 just below: {r.returncode}, {r.err[:100]!r}")


# --- the program: -test, start, reload ---

def program_config(t, c, node, name="config", ca=CA, **sections):
    """Files for the program with this certificate. Returns the configuration as a structure."""
    t.write(f"{name}-ca.crt", ca.cert.pem)
    t.write(f"{name}.crt", c if isinstance(c, str) else c.pem)
    t.write(f"{name}.key", pem_key(t, node), 0o600)
    t.write("keys", t.add_key(wire.Key()).text + "\n")
    return {**base_config(), "listen": {"host": "0.0.0.0", "port": PORT}, "tun": {"disabled": True}, "bok": {"key_file": t.path("keys")},
            "pki": {"ca": t.path(f"{name}-ca.crt"), "cert": t.path(f"{name}.crt"), "key": t.path(f"{name}.key")}, **sections}


def tested(t, config, binary=None, **options):
    t.write("config.yml", config if isinstance(config, str) else yaml_head(config))
    return t.run(binary or t.bok, "-test", "-config", t.path("config.yml"), **options)


@test(secs=4, namespace=False)
def test_mode(t):
    """bok -test: the text for every size in the log, exit code 0, behind the warnings of section 5.7 and before those about names"""
    node = os.urandom(32)
    for what, c in cases(node):
        r = tested(t, program_config(t, c, node))
        t.equal((r.returncode, r.err), (0, ""), f"{what}: exit code and stderr")
        t.equal(logged(r.out), [warning(c)] if warning(c) else [], f"{what}: warnings")
    # All warnings of section 5.7 that go together.
    c = sized(1500, node)
    config = program_config(t, c, node, lighthouse={"am_lighthouse": True, "hosts": []}, listen={"host": "0.0.0.0", "port": 4242, "send_recv_error": "never", "accept_recv_error": "never"},
                            static_host_map={"10.20.30.9": ["vpn.example.com:23817"]})
    r = tested(t, config)
    found = [m for m in logged(r.out, "public_addrs is not set|port of Nebula|recovery after a crash|contains host names|is large")]
    t.equal((r.returncode, len(found)), (0, 6), f"number of warnings: {found}")
    t.equal([i for i, m in enumerate(found) if "is large" in m], [5], "the size comes behind those of section 5.7")
    config["bok_names"] = {"zone": "lab"}
    found = [m for m in logged(tested(t, config).out, "is large|bok_names")]
    t.equal(["bok_names" in m for m in found], [False, True], f"the size comes before those about names: {found}")
    config["logging"] = {"level": "info", "format": "json"}
    r = tested(t, config)
    lines = [json.loads(x) for x in r.out.splitlines() if x.startswith("{") and "is large" in x and '"msg"' in x]
    t.equal([(x["msg"], x["level"].lower().startswith("warn"), x.get("subsystem")) for x in lines], [(warning(c), True, "bok")], "in a log in JSON")


def comparable(r):
    """What a run of -test shows, without times, versions and the new warning."""
    lines = [re.sub(r"^time=\S+ ", "", x) for x in r.out.splitlines() if "is large" not in x]
    return r.returncode, r.err, [re.sub(r"1\.[0-9]+\.[0-9]+\S* \(nebula", "(nebula", x) for x in lines]


@test(secs=6, namespace=False, previous=True)
def sources(t):
    """pki.cert as a file, PEM text, link, with both versions, missing, damaged and as a pipe: everything else is as with 1.1.0"""
    if not t.release_110:
        t.skip("there is no tag v1.1.0 to build that version from")
    old, node = f"{t.release_110}/bin/bok", os.urandom(32)
    big, small = make(["g" * 1500], node=node), make(["phones"], node=node)
    v1 = make(["g" * 600, "h" * 590], node=node, version=1)
    same = size.fit(size.size(v1), lambda n: make(["g" * n], node=node))
    more = size.fit(size.size(v1) + 1, lambda n: make(["g" * n], node=node))
    strange = enroll.to_pem("NEBULA CERTIFICATE V3", big.raw)
    curve = CA.issue("node-a", b"\4" + os.urandom(64), networks=["10.20.30.7/24"], groups=["g" * 2000], curve=7).pem
    damaged = enroll.to_pem("NEBULA CERTIFICATE V2", big.raw[:-40])
    rows = [("a file", big.pem, big), ("a small one", small.pem, None), ("text behind the block", big.pem + "\n# note\n", big), ("both versions, version 2 is larger", v1.pem + more.pem, more), ("the other order", more.pem + v1.pem, more),
            ("both versions of the same size", v1.pem + same.pem, v1), ("the same size, version 2 first", same.pem + v1.pem, same), ("version 1 alone", v1.pem, v1),
            ("empty file", "", None), ("no certificate", "hello\n", None), ("a damaged one", damaged, None), ("half of a block", big.pem[:900], None),
            ("an unknown version before it", strange + big.pem, big), ("an unknown curve before it", curve + big.pem, big), ("a damaged one before it", damaged + big.pem, big), ("a damaged one behind it", big.pem + damaged, big),
            ("another block before it", small.pem.replace("CERTIFICATE V2", "SOMETHING") + big.pem, big), ("the CA", CA.cert.pem, None), ("two of the same version", small.pem + big.pem, big)]

    def compare(what, config, want, **options):
        new, before = tested(t, config, **options), tested(t, config, old, **options)
        t.equal(comparable(new), comparable(before), f"{what}: exit code, errors and log as with 1.1.0")
        # Nebula reports a certificate that it cannot use itself, so a warning is demanded only if the node would start.
        if before.returncode == 0:
            t.equal(logged(new.out), [warning(want)] if want and warning(want) else [], f"{what}: warnings")
        else:
            t.check(len(logged(new.out)) <= 1, f"{what}: at most one warning")
        return before
    codes = {}
    for what, text, want in rows:
        codes[what] = compare(what, program_config(t, text, node), want).returncode
    t.equal([codes[x] for x in ("a file", "both versions, version 2 is larger", "both versions of the same size", "version 1 alone")], [0] * 4, "precondition: these are usable")
    config = program_config(t, big, node)
    t.equal(compare("PEM text in the configuration", put(config, "pki.cert", big.pem), big).returncode, 0, "PEM text is usable")
    os.symlink(t.path("config.crt"), t.path("link.crt"))
    t.equal(compare("a link", put(config, "pki.cert", t.path("link.crt")), big).returncode, 0, "a link is usable")
    for what, path in (("missing", t.path("nowhere.crt")), ("a directory", t.path(".")), ("empty text", ""), ("a device", "/dev/null")):
        compare(what, put(config, "pki.cert", path), None)
    no_cert = json.loads(json.dumps(config))
    del no_cert["pki"]["cert"]
    compare("without the option", no_cert, None)
    # A file of more than 1 MiB whose certificate is at the beginning.
    compare("2 MiB behind the certificate", program_config(t, big.pem + "# filler\n" * 250000, node), big)
    # Only the first MiB is looked at for the warning. Nebula reads all of it, and skips blocks of a version that it does not know.
    unknown = enroll.to_pem("NEBULA CERTIFICATE V3", small.raw)
    behind = unknown * (1 + (1 << 20) // len(unknown)) + big.pem
    t.equal(compare("a certificate behind the first MiB", program_config(t, behind, node), None).returncode, 0, "it is usable")
    # Pipes, as from "bok -config ... <(command)". The writer ends with an error if somebody opens and closes it before.
    for binary, name in ((t.bok, "this version"), (old, "1.1.0")):
        config = program_config(t, small, node)
        r, w = os.pipe()
        process = subprocess.Popen(["sh", "-c", 'exec cat "$1" >&"$2"', "sh", t.path("config.crt"), str(w)], pass_fds=[w])
        os.close(w)
        result = tested(t, put(config, "pki.cert", f"/dev/fd/{r}"), binary, pass_fds=[r])
        os.close(r)
        t.equal((result.returncode, result.err, logged(result.out), process.wait(5)), (0, "", [], 0), f"a pipe, {name}")
        path = t.path(f"fifo-{name.split()[0]}")
        os.mkfifo(path)
        t.write("big.crt", big.pem)
        process = subprocess.Popen(["sh", "-c", 'exec cat "$1" >"$2"', "sh", t.path("big.crt"), path])
        result = tested(t, put(config, "pki.cert", path), binary)
        t.equal((result.returncode, result.err, logged(result.out), process.wait(5)), (0, "", [], 0), f"a named pipe, {name}")


@test(secs=12)
def node_log(t):
    """The log of a node: one warning at the start and after each reload, about the certificate of the new settings"""
    n, node = Lab(t, "L").L, os.urandom(32)

    def use(c, **changes):
        config = program_config(t, c, node)
        n.config["pki"].update({**config["pki"], **changes})
        return c

    def messages(since=0):
        return logged(n.log()[since:])
    big, small = make(["g" * 1500], ["10.20.30.10/24"], node=node), make(["phones"], ["10.20.30.10/24"], node=node)
    middle = sized(1400, node, networks=["10.20.30.10/24"])
    use(big)
    n.start()
    t.equal(messages(), [warning(big)], "at the start")
    for what, c in (("the same certificate", big), ("a smaller one", small), ("a larger one", middle), ("the largest", sized(9002, node, networks=["10.20.30.10/24"])), ("the small one again", small)):
        use(c)
        since = len(n.log())
        t.check("Disguise settings reloaded" in n.reload(), f"{what}: the reload was successful")
        time.sleep(0.2)
        t.equal(messages(since), [warning(c)] if warning(c) else [], f"reload with {what}")
    # Not used by Nebula, because of another address or because it does not belong to the key: the warning is about the new one
    # nevertheless.
    for what, c, reason in (("another address", make(["g" * 1300], ["10.20.30.11/24"], node=node), "Networks in new cert was different"),
                            ("another key", make(["g" * 1350], ["10.20.30.10/24"]), "Could not load client cert")):
        since = len(n.log())
        use(c)
        n.write()
        n.ctl("reload")
        t.check(n.grep(reason, since), f"{what}: precondition: Nebula keeps the previous certificate")
        t.equal(messages(since), [warning(c)], f"reload with a certificate that is not used, {what}")
    # With an error in the section bok there is none.
    use(big)
    n.config["bok"]["max_datagram"] = 5
    since = len(n.log())
    n.reload()
    time.sleep(0.2)
    t.check("bok section cannot be used" in n.log()[since:] and messages(since) == [], "reload with a wrong section bok: no warning")
    n.config["bok"]["max_datagram"] = 1232
    since = len(n.log())
    n.reload()
    time.sleep(0.2)
    t.equal(messages(since), [warning(big)], "the correct section again")
    n.stop()
    # A named pipe: the node starts, and the program that writes ends without an error.
    use(small)
    os.mkfifo("/run/node.crt")
    n.config["pki"]["cert"] = "/run/node.crt"
    writer = subprocess.Popen(["sh", "-c", 'exec cat "$1" >/run/node.crt', "sh", t.path("config.crt")])
    since = len(n.log())
    n.start()
    t.equal((writer.wait(5), messages(since)), (0, []), "a named pipe as pki.cert")


# --- the library ---

@test(secs=4, library=True)
def check(t):
    """bok_check: the text for every size in warnings, behind those of sections 12.7 and 5.7 and before those about names"""
    host, key, node = Host(t), t.add_key(wire.Key()).text, os.urandom(32)

    def result(config, *certs):
        r = host.check(json.dumps(config), key, json.dumps({"ca": CA.cert.pem, "cert": "".join(c.pem for c in certs), "key": pem_key(t, node)}))
        t.need("error" not in r, f"accepted: {str(r)[:300]}")
        return r["warnings"]
    for what, c in cases(node):
        config = put(base_config(), "lighthouse.hosts", ["10.20.30.10"])
        t.equal(result(config, c), [warning(c)] if warning(c) else [], f"{what}: warnings")
    v1 = make(["g" * 600, "h" * 590], node=node, version=1)
    for what, certs, want in (("version 1 is larger", (v1, make(["phones"], node=node)), v1), ("version 2 is larger", (v1, c := make(["g" * 1300], node=node)), c)):
        t.equal(result(base_config(), *certs), [warning(want)], f"both versions, {what}")
    config = {**base_config(), "sshd": {"enabled": True}, "listen": {"host": "0.0.0.0", "port": 4242}, "static_host_map": {"10.20.30.10": ["vpn.example.com:23817"]}, "bok_names": {"zone": "lab", "hosts": {"printer": "192.0.2.10"}}}
    got = [next((k for k in ("sshd", "4242", "host names", "is large", "bok_names.zone", "bok_names.hosts") if k in w), w) for w in result(config, sized(1300, node))]
    t.equal(got, ["sshd", "4242", "host names", "is large", "bok_names.zone", "bok_names.hosts"], "order of the warnings")


@test(secs=12, library=True)
def library_log(t):
    """The log of the library: bok_start, bok_start_names and bok_reload"""
    lab, node = Lab(t, "LA", library="A"), os.urandom(32)
    n = lab.A
    big, small = make(["g" * 1500], ["10.20.30.1/24"], node=node), make(["phones"], ["10.20.30.1/24"], node=node)

    def use(c):
        n.pki = {"ca": CA.cert.pem, "cert": c.pem, "key": pem_key(t, node)}
    for what, c in (("large", big), ("small", small)):
        use(c)
        want = [warning(c)] if warning(c) else []
        since = len(n.log())
        n.start()
        t.equal(logged(n.log()[since:]), want, f"bok_start, {what}")
        n.host.call("bok_stop")
        since, log = len(n.log()), n.open_log()
        error = n.host.call("bok_start_names", *n.arguments(), None, n.tun(), log, -1)
        n.host.do("close", log)
        t.equal((error, logged(n.log()[since:])), (None, want), f"bok_start_names, {what}")
        for then in (big, small, big):
            use(then)
            since = len(n.log())
            n.reload()
            t.equal(logged(n.log()[since:]), [warning(then)] if warning(then) else [], f"bok_reload with {'a large' if then is big else 'a small'} one")
        n.host.call("bok_stop")


# --- bok invite and bok enroll ---

@test(secs=12, cost=3, namespace=False)
def invite(t):
    """bok invite: the text before the question for every size, and certificate and file are written as before"""
    office = Office(t)
    for i, (what, c) in enumerate(cases(None)):
        if "unsafe" in what:
            continue  # bok invite signs none
        o = office.copy(f"office-{i}")
        # The certificate of bok invite: its own CA and time, the same lengths.
        args = ["node-a", "-networks", ",".join(c.networks), "-groups", ",".join(c.groups), "-file", "x.invite"]
        w = o.window(*args, size=(160, 60)).yes()
        t.equal(w.end(30), 0, f"{what}: exit code: {w.err[-300:]!r}")
        got = o.phones()
        t.need(len(got) == 1 and o.exists("x.invite"), f"{what}: certificate and file")
        t.equal(size.size(got[0]), size.size(c), f"{what}: precondition: S")
        t.equal(unwrapped_warnings(w.plain.split("Type yes")[0]), size_only(warning(got[0])), f"{what}: warnings before the question")
        t.check("is large" not in w.plain.split("Type yes")[1] + w.out + w.err, f"{what}: not repeated behind it")


def unwrapped_warnings(text):
    """The warnings about the size, without spaces, because a terminal also breaks lines inside of words."""
    return re.findall("Warning:(thecertificate.*?orfewernetworks[.])", "".join(text.split()))


def size_only(text):
    return ["".join(text.split())] if text else []


@test(secs=8, cost=2, namespace=False)
def enrolment(t):
    """bok enroll: the text on stderr for every size, for a new certificate and for an existing one with -cert"""
    office, phone = Office(t), Phone("node-a")
    q, files = phone.request, {}
    office.write("request.txt", q.text)
    os.mkdir(f"{office.dir}/out")
    for i, (what, c) in enumerate(cases(None)):
        def run(*args, out):
            r = t.run(t.bok, "enroll", "-template", "phone.yml", "-out", out, "-check", q.code, *args, "request.txt", cwd=office.dir, input=b"", start_new_session=True)
            t.equal(r.returncode, 0, f"{what}: exit code: {r.err[-300:]!r}")
            return r
        if "unsafe" not in what:
            r = run("-name", "node-a", "-networks", ",".join(c.networks), *(["-groups", ",".join(c.groups)] if c.groups else []), out=f"out/{i}.reply")
            got = read_pem(office.read(f"out/{i}.reply.crt"))
            t.equal(size.size(got), size.size(c), f"{what}: precondition: S")
            t.equal(unwrapped_warnings(r.err), size_only(warning(got)), f"{what}: warnings")
            t.equal(phone.open(office.read(f"out/{i}.reply")).cert.raw, got.raw, f"{what}: the reply contains it")
        # An existing certificate of the same phone.
        existing = office.ca.issue("node-a", q.node, networks=c.networks, groups=c.groups, unsafe=c.unsafe)
        office.write(f"out/{i}.crt", existing.pem)
        r = run("-cert", f"out/{i}.crt", out=f"out/{i}-again.reply")
        t.equal(unwrapped_warnings(r.err), size_only(warning(existing)), f"{what}, with -cert: warnings")
        files[what] = existing
    t.check(sum(bool(warning(c)) for c in files.values()) >= 6, "precondition: most of them are large")


# --- real networks: lengths in the capture ---

def handshakes(lab, senders):
    """The handshake messages that these nodes have sent: (sender, message, way, length of the datagram without padding)."""
    out = []
    addresses = {n.addr: n.name for n in senders}
    for p, d in lab.decode(lab.capture.select(src=list(addresses))):
        if d.form != "packet":
            continue
        plain, way = d.plain, "direct"
        if plain[:2] == b"\x11\x01":
            plain, way = plain[16:-16], "relayed"
        if plain[:2] == b"\x10\x00":
            out.append((addresses[p.src], int.from_bytes(plain[8:16], "big"), way, len(d.plain) + wire.OVERHEAD))
    return out


def captured(t, curve, version):
    """Both messages on both ways, with and without groups. A and B only reach each other through the relay."""
    s, lab = Signer(t, curve), Lab(t, "LARB", isolated="AB")
    for what, groups, several, more in (("no groups", (), 0, ()), ("60 groups", SIXTY, 0, ()), ("networks", ("servers",), 20 * (version == 2), ("-unsafe-networks", "192.0.2.0/25,198.51.100.0/24"))):
        lengths = {}
        for n in lab.nodes.values():
            networks = [f"{n.vpn}/24", *(f"2001:db8:{i}::{HOSTS[n.name]}/64" for i in range(several))]
            r = s.sign(f"node-{n.name}", *more, networks=networks, groups=groups, version=version)
            t.need(r.returncode == 0, f"bok-cert sign: {r.err}")
            n.config["pki"] = {"ca": f"{s.dir}/ca.crt", "cert": f"{s.dir}/{s.count}.crt", "key": f"{s.dir}/{s.count}.key"}
            lengths[n.name] = size.lengths(size.handshake_length(r.cert), r.cert.curve)
        lab.start()
        t.need(lab.connected(lab.A, lab.B), f"{what}: the nodes reach each other")
        time.sleep(0.3)
        found = handshakes(lab, lab.nodes.values())
        seen = {}
        for name, message, way, length in found:
            if way == "relayed" and name == "R":
                continue  # passed on for somebody else
            short = lengths[name][message, way] - length
            seen.setdefault((message, way), []).append(short)
            t.check(0 <= short <= 4 * message, f"{what}, message {message}, {way}, from {name}: calculated {lengths[name][message, way]}, captured {length}")
        t.equal(sorted(seen), [(1, "direct"), (1, "relayed"), (2, "direct"), (2, "relayed")], f"{what}: messages in the capture")
        t.check(all(min(x) <= 2 for x in seen.values()), f"{what}: usual difference 0 or 1: {seen}")
        t.note(**{what.replace(" ", "_"): {f"{m} {w}": max(lengths[n][m, w] for n in lengths) for m, w in seen}})
        for n in lab.nodes.values():
            n.stop()
        time.sleep(0.3)
        lab.capture.packets.clear()


@test(secs=14)
def capture_25519_v1(t):
    """Lengths of both messages in the capture, direct and relayed: Curve25519, version 1"""
    captured(t, "25519", 1)


@test(secs=14)
def capture_25519_v2(t):
    """The same: Curve25519, version 2"""
    captured(t, "25519", 2)


@test(secs=14)
def capture_p256_v1(t):
    """The same: P256, version 1"""
    captured(t, "P256", 1)


@test(secs=14)
def capture_p256_v2(t):
    """The same: P256, version 2"""
    captured(t, "P256", 2)


# --- real networks: limits ---

def limit(t, way, good, bad, family=4, fragments=True):
    """Two nodes with certificates of the length H on both sides: good connects, bad does not."""
    lab = Lab(t, "LAB" if way == "direct" else "LARB", family=family, isolated="" if way == "direct" else "AB")
    small = {}
    if not fragments:
        # No node puts fragments together, as if they were lost on the way.
        for n in lab.nodes:
            for name in ("ipv4/ipfrag", "ipv6/ip6frag"):
                for end in ("low", "high"):
                    lab.nodes[n].sh(f"sh -c 'echo 0 >/proc/sys/net/{name}_{end}_thresh'")

    def use(h):
        for n in lab.nodes.values():
            node = small.setdefault(n.name, os.urandom(32))
            networks = [f"{n.vpn}/24"]
            c = size.fit(h, lambda k: make(["g" * k], networks, f"node-{n.name}", node=node), size.handshake_length) if n.name in "AB" else make(["servers"], networks, f"node-{n.name}", node=node)
            config = program_config(t, c, node, f"net-{n.name}")
            n.config["pki"] = config["pki"]
        lab.capture.packets.clear()
        lab.start()

    def longest():
        """The longest message 2 between A and B."""
        return max((length for _, message, w, length in handshakes(lab, (lab.A, lab.B)) if w == way and message == 2), default=0)
    want = {h: size.lengths(h)[2, way] for h in (good, bad)}
    use(good)
    t.check(lab.connected(lab.A, lab.B, 20), f"H {good}, message 2 with up to {want[good]} bytes: the nodes connect")
    t.check(want[good] - 8 <= longest() <= want[good], f"precondition: length of message 2: {longest()}, calculated {want[good]}")
    for n in lab.nodes.values():
        n.stop()
    use(bad)
    t.need(all(lab.connected(n, lab.L, 10) for n in (lab.A, lab.B)), "precondition: both nodes reach the lighthouse")
    if way == "relayed":
        t.need(all(lab.connected(n, lab.R, 10) for n in (lab.A, lab.B)), "precondition: and the relay")
    t.check(not lab.connected(lab.A, lab.B, 12), f"H {bad}, message 2 with up to {want[bad]} bytes: the nodes do not connect")
    t.check(want[bad] - 8 <= longest() <= want[bad], f"precondition: message 2 was sent with {longest()} bytes, calculated {want[bad]}")
    t.note(connects=want[good], does_not=want[bad])


@test(secs=30, cost=0)
def limit_ipv4_direct(t):
    """Fragments are dropped, IPv4: 1472 bytes connect, 1475 do not"""
    limit(t, "direct", 1278, 1281, fragments=False)


@test(secs=30, cost=0)
def limit_ipv4_relayed(t):
    """The same through a relay"""
    limit(t, "relayed", 1246, 1249, fragments=False)


@test(secs=30, cost=0)
def limit_ipv6_direct(t):
    """Fragments are dropped, IPv6: 1452 bytes connect, 1455 do not"""
    limit(t, "direct", 1258, 1261, 6, fragments=False)


@test(secs=30, cost=0)
def limit_ipv6_relayed(t):
    """The same through a relay"""
    limit(t, "relayed", 1226, 1229, 6, fragments=False)


@test(secs=30, cost=0)
def limit_buffer_direct(t):
    """Default settings, fragments arrive: 9001 bytes connect, 9004 do not"""
    limit(t, "direct", 8807, 8810)


@test(secs=30, cost=0)
def limit_buffer_relayed(t):
    """The same through a relay"""
    limit(t, "relayed", 8775, 8778)


@test(secs=16, previous=True)
def older_versions(t):
    """Nodes with 1.0.0 and 1.1.0 and 70 groups connect with this version, whoever begins"""
    if not t.previous or not t.release_110:
        t.skip("there are no tags to build the older versions from")
    lab = Lab(t, "LABC")
    lab.B.binary, lab.C.binary = f"{t.release_110}/bin/bok", f"{t.previous}/bin/bok"
    for n in lab.nodes.values():
        node = os.urandom(32)
        c = make([f"group-{i:04}" for i in range(70)], [f"{n.vpn}/24"], f"node-{n.name}", node=node)
        n.config["pki"] = program_config(t, c, node, f"net-{n.name}")["pki"]
    for what, pairs in (("this version begins", ((lab.A, lab.B), (lab.A, lab.C))), ("the older one begins", ((lab.B, lab.A), (lab.C, lab.A)))):
        lab.start()
        for a, b in pairs:
            since = time.time()
            t.check(lab.connected(a, b, 20), f"{what}: {a.name} and {b.name} connect")
            first = [(p.src, p.dst) for p, d in lab.decode(lab.capture.select({a.addr, b.addr}, {a.addr, b.addr}, since=since)) if d.is_handshake1]
            t.check(first and first[0] == (a.addr, b.addr), f"{what}: precondition: {a.name} sends message 1")
        for n in lab.nodes.values():
            n.stop()

