"""The bok section and the key file: every row of DESIGN 4.4, every limit of 4.2 and 4.3.

Runs "bok -test" as the ordinary user, without namespaces.
"""
import os
import re

import wire
from harness import test

HEAD = """\
pki: {{ca: {0}/ca.crt, cert: {0}/node-alpha.crt, key: {0}/node-alpha.key}}
static_host_map: {{"10.99.0.10": ["192.0.2.10:23817"]}}
lighthouse: {{am_lighthouse: false, hosts: ["10.99.0.10"]}}
listen: {{host: 0.0.0.0, port: 23817}}
tun: {{disabled: true}}
firewall: {{outbound: [{{port: any, proto: any, host: any}}], inbound: [{{port: any, proto: any, host: any}}]}}
"""
BOK_LINE = 7


class Checker:
    def __init__(self, t):
        self.t = t
        self.head = HEAD.format(t.pki)
        self.key = t.add_key(wire.Key())
        self.keys = t.write("keys", self.key.text + "\n")
        self.path = t.path("config.yml")

    def run(self, path=None):
        return self.t.run(self.t.bok, "-test", "-config", path or self.path)

    def section(self, text, head=None):
        """Writes the configuration. {keys} in the section becomes the path of the key file."""
        self.t.write("config.yml", (head or self.head) + text.replace("{keys}", self.keys))

    def valid(self, what, path=None):
        r = self.run(path)
        self.t.check(r.returncode == 0, f"{what}: must be accepted, got code {r.returncode}: {r.err.strip()[:300]}")
        self.t.equal(r.err, "", f"{what}: output on stderr")
        return r

    def invalid(self, what, text, path=None):
        """text is the exact message behind "bok: ". LINE stands for the line of the option
        or of its value, since the document does not say which. ANY stands for anything."""
        r = self.run(path)
        t = self.t
        t.equal(r.returncode, 1, f"{what}: exit code")
        t.check("Traceback" not in r.err and "goroutine" not in r.err, f"{what}: no crash")
        want = re.escape("bok: " + text.replace("FILE", self.path).replace("KEYS", self.keys))
        lines = "|".join(str(BOK_LINE + i) for i in range(0, 8))
        want = want.replace("LINE", f"({lines})").replace("ANY", ".+") + r"\n?"
        t.check(re.fullmatch(want, r.err, re.DOTALL), f"{what}: expected {text!r}, got {r.err.strip()!r}")
        return r

    def line_of(self, r):
        m = re.search(re.escape(self.path) + r":(\d+): ", r.err)
        return int(m[1]) if m else None


KEYED = "bok:\n  key_file: {keys}\n"


@test(secs=6, namespace=False)
def section_errors(t):
    """The section as a whole: missing, empty, not a mapping, unknown options"""
    c = Checker(t)
    c.section("")
    c.invalid("no section", "no bok section in FILE")
    for name, text in (("empty", "bok:\n"), ("null", "bok: null\n"), ("list", "bok: [1]\n"), ("text", "bok: yes please\n"),
                       ("number", "bok: 5\n"), ("false", "bok: false\n"), ("empty text", 'bok: ""\n')):
        c.section(text)
        r = c.invalid(f"{name} as section", "FILE:LINE: bok: must be a mapping")
        t.equal(c.line_of(r), BOK_LINE, f"line number for {name}")
    c.section("bok: {}\n")
    c.invalid("empty mapping", "FILE:LINE: bok.key_file: missing")
    c.section(KEYED + "  keyfile: x\n")
    t.equal(c.line_of(c.invalid("unknown option", "FILE:LINE: bok.keyfile: unknown option")), BOK_LINE + 2, "line number")
    c.section(KEYED + "  plain: true\n")
    c.invalid("an option to run without the disguise", "FILE:LINE: bok.plain: unknown option")
    c.section(KEYED + "  zz: 1\n  aa: 1\n  max_datagram: 1\n")
    c.invalid("the first of two unknown options by alphabet, before wrong values", "FILE:LINE: bok.aa: unknown option")
    c.section(KEYED + "  junk: {count: 1}\n")
    c.invalid("unknown option in junk", "FILE:LINE: bok.junk.count: unknown option")
    for name in ("Key_File", "a" * 33, "a b", "käse", c.key.text, '"a\\nb"'):
        c.section(KEYED + f"  {name}: 1\n")
        r = c.invalid("unknown option with an unusual name", "FILE:LINE: bok: unknown option")
        t.check(name not in r.err, "the name is not printed")
    c.section(KEYED + f"  {'a' * 32}: 1\n")
    c.invalid("unknown option of 32 characters", f"FILE:LINE: bok.{'a' * 32}: unknown option")
    c.section(KEYED + "  key_file: {keys}\n")
    c.invalid("option twice, message of Nebula's loader", "ANY")
    c.section(KEYED + "  ? null\n  : 5\n")
    c.valid("a null key is dropped, as in the rest of the file")


@test(secs=8, namespace=False)
def option_errors(t):
    """Wrong types and values of every option, with the exact message and line"""
    c = Checker(t)
    integers = {"max_datagram": (576, 1452), "padding_max": (0, 1024)}
    junk = {"count_min": (0, 16), "count_max": (0, 16), "size_min": (52, 1232), "size_max": (52, 1232)}
    for name, (lo, hi), before in [(k, v, "") for k, v in integers.items()] + [(k, v, "junk") for k, v in junk.items()]:
        full = f"junk.{name}" if before else name
        text = KEYED.replace("{keys}", c.keys) + ("  junk:\n    {}: {}\n" if before else "  {}: {}\n")
        line = BOK_LINE + (3 if before else 2)
        for value in ("1000.0", '"100"', "", "null", "true", "ten", "[100]", "{a: 100}", ".inf", "2026-01-01"):
            c.section(text.format(name, value))
            r = c.invalid(f"{full}: {value or 'nothing'}", f"FILE:LINE: bok.{full}: must be an integer")
            t.equal(c.line_of(r), line, f"line number for {full}")
        for value in (lo - 1, hi + 1, -(10**9), 10**12, 2**63 - 1, -(2**63), 2**64 - 1):
            c.section(text.format(name, value))
            c.invalid(f"{full}: {value}", f"FILE:LINE: bok.{full}: must be between {lo} and {hi}")
        # The YAML library reads numbers beyond 64 bits as floats, so both messages are right.
        for value in (2**64, -(2**63) - 1):
            c.section(text.format(name, value))
            c.invalid(f"{full}: {value}", f"FILE:LINE: bok.{full}: must be ANY")
        for value in (lo, hi):
            # The other end of the range moves along, so that minimum and maximum fit.
            more = ("\n    " + (name.replace("min", "max") if "min" in name else name.replace("max", "min")) + f": {value}"
                    if before else "")
            c.section(text.format(name, str(value) + more) + ("  junk: {size_min: 52, size_max: 100}\n"
                                                              if name == "max_datagram" else ""))
            c.valid(f"{full}: {value}")
    for value, wrong in (("5", "a string"), ("", "a string"), ("[a]", "a string"), ("{a: b}", "a string"), ("true", "a string")):
        c.section(f"bok:\n  key_file: {value}\n")
        c.invalid(f"key_file: {value}", f"FILE:LINE: bok.key_file: must be {wrong}")
    for value in ("keys", "./keys", "~/keys", '""'):
        c.section(f"bok:\n  key_file: {value}\n")
        c.invalid(f"key_file: {value}", "FILE:LINE: bok.key_file: must be an absolute path")
    for value in ("5", "x", "", "null"):
        c.section(KEYED + f"  junk: {value}\n")
        c.invalid(f"junk: {value}", "FILE:LINE: bok.junk: must be a mapping")
    c.section(KEYED + "  junk: []\n")
    c.invalid("junk: []", "FILE:LINE: bok.junk: must be a mapping")


@test(secs=4, namespace=False)
def relations(t):
    """Minimum above maximum, also through defaults, and the order of the errors"""
    c = Checker(t)
    for text, what in (("count_min: 6", "count"), ("count_max: 1", "count"), ("count_min: 3, count_max: 2", "count"),
                       ("size_min: 513", "size"), ("size_max: 63", "size"), ("size_min: 300, size_max: 299", "size")):
        c.section(KEYED + f"  junk: {{{text}}}\n")
        c.invalid(text, f"FILE:LINE: bok.junk: {what}_min is above {what}_max")
    c.section(KEYED + "  max_datagram: 600\n  junk: {size_max: 601}\n")
    c.invalid("size above max_datagram", "FILE:LINE: bok.junk.size_max: must be between 52 and 600")
    for text in ("count_min: 0, count_max: 0", "count_min: 5", "count_max: 2", "size_min: 512", "size_max: 64"):
        c.section(KEYED + f"  junk: {{{text}}}\n")
        c.valid(text)
    c.section("bok:\n  junk: 1\n  padding_max: x\n  max_datagram: x\n  public_addrs: x\n  key_file: x\n")
    for option, fixed in (("key_file: must be an absolute path", "key_file: /x"), ("public_addrs: must be a list", "public_addrs: []"),
                          ("max_datagram: must be an integer", "max_datagram: 1000"), ("padding_max: must be an integer", "padding_max: 0"),
                          ("junk: must be a mapping", "junk: {}")):
        c.invalid("the first error in the order of the table", f"FILE:LINE: bok.{option}")
        with open(c.path) as f:
            s = f.read()
        t.write("config.yml", re.sub(rf"(?m)^  {fixed.split(':')[0]}: .*$", f"  {fixed}", s))
    c.invalid("the key file comes last", "key file /x: no such file or directory")


@test(secs=5, namespace=False)
def public_addrs(t):
    """Valid and invalid entries of public_addrs"""
    c = Checker(t)
    for value in ("5", "192.0.2.1", "", "{a: b}"):
        c.section(KEYED + f"  public_addrs: {value}\n")
        c.invalid(f"public_addrs: {value}", "FILE:LINE: bok.public_addrs: must be a list")
    good = ("192.0.2.1", "192.0.2.1:1", "192.0.2.1:65535", "2001:db8::1", "[2001:db8::1]:5000", "::ffff:192.0.2.1", "10.0.0.1",
            "127.0.0.1", "fe80::1", "64:ff9b::1.2.3.4", "2001:db8::1:4242")
    c.section(KEYED + "  public_addrs: [" + ", ".join(f'"{g}"' for g in good * 2) + "]\n")
    c.valid("all valid forms, each of them twice")
    c.section(KEYED + "  public_addrs: []\n")
    c.valid("an empty list")
    for bad in ("example.com", "example.com:23817", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:", "192.0.2", "192.0.2.01",
                "fe80::1%eth0", "[fe80::1%eth0]:1", "[2001:db8::1]", "0.0.0.0", "0.0.0.0:5", "::", "[::]:5", "224.0.0.1", "ff02::1",
                "[ff02::1]:9", "192.0.2.0/24", " 192.0.2.1", "", ":23817", "::ffff:0.0.0.0", "::ffff:224.0.0.1", c.key.text):
        c.section(KEYED + f'  public_addrs:\n    - 192.0.2.1\n    - "{bad}"\n')
        r = c.invalid(f"entry {bad[:20]!r}", "FILE:LINE: bok.public_addrs: entry 2 is not an address or address:port")
        t.check(not bad.strip() or len(bad) < 8 or bad not in r.err, "the value is not printed")
    # The document does not name the message for an entry of another type.
    for bad in ("5", "null", "[a]", "1.5"):
        c.section(KEYED + f"  public_addrs: [{bad}]\n")
        c.invalid(f"entry of another type: {bad}", "FILE:LINE: bok.public_addrs: ANY")
    dynamic = c.head.replace("port: 23817}", "port: 0}")
    unset = c.head.replace(", port: 23817}", "}")
    for name, head in (("listen.port 0", dynamic), ("no listen.port", unset)):
        c.section(KEYED + '  public_addrs: ["192.0.2.1:5", "192.0.2.1"]\n', head)
        c.invalid(name, "FILE:LINE: bok.public_addrs: entry 2 has no port and listen.port is 0")
        c.section(KEYED + '  public_addrs: ["192.0.2.1:5"]\n', head)
        c.valid(f"{name}, all entries with a port")
        c.section(KEYED, head)
        c.valid(f"{name}, no entries")


@test(secs=5, namespace=False)
def key_file(t):
    """Every rule for the key file"""
    c = Checker(t)
    keys = [t.add_key(wire.Key()) for _ in range(5)]
    text = [k.text for k in keys]
    c.section(KEYED)

    def case(what, content, error=None, mode=0o600):
        if os.path.exists(c.keys):
            os.unlink(c.keys)  # it may be read-only
        t.write("keys", content, mode)
        if error:
            return c.invalid(what, "key file KEYS: " + error)
        return c.valid(what)
    case("one key", text[0])
    case("four keys", "\n".join(text[:4]) + "\n")
    case("comments, blank lines, white space, CRLF", f"# comment\r\n\r\n \t{text[0]} \t\r\n   \n  # indented comment\n{text[1]}")
    case("five keys", "\n".join(text), "more than four keys")
    case("no key", "", "no key")
    case("only comments", "# a\n\n#b\n", "no key")
    case("twice", f"{text[0]}\n# x\n{text[1]}\n{text[0]}\n", "line 4: repeats the key in line 1")
    good = text[0]
    loose = wire.key_text(bytes(32))[:-2] + "B="
    for what, line in (("something behind the key", good + " # mine"), ("two keys in a line", f"{good} {text[1]}"),
                       ("one character less", good[:-1]), ("one character more", good + "A"), ("no prefix", good[5:]),
                       ("unknown format", "bok2:" + good[5:]), ("upper case prefix", "BOK1:" + good[5:]),
                       ("space behind the prefix", "bok1: " + good[5:]), ("unused bits not zero", loose),
                       ("31 bytes", "bok1:" + wire.base64.b64encode(bytes(31)).decode()), ("33 bytes", "bok1:" + wire.base64.b64encode(bytes(33)).decode()),
                       ("CR inside", good[:20] + "\r" + good[20:]), ("NUL inside", good[:20] + "\0" + good[21:]), ("garbage", "hello"),
                       ("URL alphabet", "bok1:" + "-" * 43 + "="), ("byte order mark", "\ufeff" + good), ("no-break space", "\u00a0" + good)):
        case(what, f"\n{line}\n{text[1]}\n", "line 2: not a bok1 key")
    case("64 KiB", good + "\n" + "#" * (65536 - 50))
    case("one byte more", good + "\n" + "#" * (65537 - 50), "larger than 64 KiB")
    for mode in (0o600, 0o640, 0o660, 0o400, 0o440, 0o641):
        case(f"mode {mode:04o}", good, None, mode)
    for mode in (0o644, 0o604, 0o602, 0o606, 0o646):
        case(f"mode {mode:04o}", good, f"accessible to all users (mode {mode:04o})", mode)
    if os.geteuid():
        case("no permission", good, "permission denied", 0o000)
    os.unlink(c.keys)
    c.invalid("missing file", "key file KEYS: no such file or directory")
    os.mkdir(c.keys)
    c.invalid("directory", "key file KEYS: not a regular file")
    os.rmdir(c.keys)
    os.mkfifo(c.keys, 0o600)
    c.invalid("named pipe, must not block", "key file KEYS: not a regular file")
    os.unlink(c.keys)
    t.write("real", good, 0o600)
    os.symlink(t.path("real"), c.keys)
    c.valid("symbolic link")
    os.chmod(t.path("real"), 0o644)
    c.invalid("symbolic link to an open file", "key file KEYS: accessible to all users (mode 0644)")
    c.section("bok:\n  key_file: /dev/null\n")
    c.invalid("device", "key file /dev/null: not a regular file")


@test(secs=4, namespace=False)
def files(t):
    """Directories, several files, symbolic links, other names, YAML features"""
    c = Checker(t)
    section = KEYED.replace("{keys}", c.keys)
    c.invalid("path that does not exist", "ANY", t.path("none"))
    t.write("other-name.conf", c.head + section)
    c.valid("a file with any name", t.path("other-name.conf"))
    os.mkdir(t.path("empty"))
    c.invalid("directory without configuration", f"no config files found at {t.path('empty')}", t.path("empty"))
    t.write("d/a.yml", c.head)
    c.invalid("no section in a directory", f"no bok section in {t.path('d')}", t.path("d"))
    t.write("d/b.txt", section)
    t.write("d/c.yml.disabled", section)
    c.invalid("other extensions do not count", f"no bok section in {t.path('d')}", t.path("d"))
    t.write("d/sub/deep/z.yaml", section)
    c.valid("nested directory, .yaml", t.path("d"))
    t.write("d/b.yml", "bok:\n")
    c.invalid("two sections, one of them empty",
              f"bok section in more than one file: {t.path('d/b.yml')}, {t.path('d/sub/deep/z.yaml')}", t.path("d"))
    os.unlink(t.path("d/b.yml"))
    os.unlink(t.path("d/sub/deep/z.yaml"))
    t.write("elsewhere.txt", section)
    os.symlink(t.path("elsewhere.txt"), t.path("d/link.yml"))
    c.valid("symbolic link to a file", t.path("d"))
    os.symlink(t.path("d"), t.path("link"))
    c.valid("symbolic link to the directory", t.path("link"))
    t.write("d/empty.yml", "")
    c.valid("an additional empty file", t.path("d"))
    c.section(KEYED + "---\nbok: 5\n")
    c.valid("only the first document counts")
    c.section("---\n" + KEYED)
    c.invalid("section in the second document", "no bok section in FILE")
    c.section("x: &all\n  key_file: {keys}\n  padding_max: 7\nbok:\n  <<: *all\n  max_datagram: 1000\n")
    c.valid("merge key")
    c.section("x: &all\n  key_file: {keys}\n  padding_max: 7000\nbok:\n  <<: *all\n")
    c.invalid("merge key with a wrong value", "FILE:LINE: bok.padding_max: must be between 0 and 1024")
    c.section("x: &k {keys}\ny: &j {count_min: 1}\nbok: {key_file: *k, junk: *j}\n")
    c.valid("aliases")
    c.section("x: &all {key_file: {keys}}\nbok: *all\n")
    c.valid("alias as section")
    c.section(KEYED + "  padding_max: 0x100\n  max_datagram: 0b10010110000\n  junk: {count_max: 0o7, size_max: 1_000}\n")
    c.valid("all integer notations")
    c.section(KEYED + "  junk: [\n")
    c.invalid("YAML error, message of Nebula's loader", "FILE: yaml: ANY")
    c.section("- a\n", head=" ")
    c.invalid("not a mapping", "FILE: yaml: ANY")


@test(secs=3, namespace=False)
def misplaced_keys(t):
    """A network key in any wrong place is never printed"""
    c = Checker(t)
    k = c.key.text
    # The harness searches all outputs. YAML errors may show 7 characters, which it permits.
    # An absolute path is printed, section 4.4, so a key behind a slash is not among the cases.
    for text in (f"bok: {k}\n", f'bok: ["{k}"]\n', f"bok:\n  key_file: {k}\n", f'bok:\n  key_file: ["{k}"]\n', KEYED + f"  key: {k}\n",
                 KEYED + f"  {k[:4]}: {k[5:]}\n", KEYED + f"  padding_max: {k}\n",
                 KEYED + f'  public_addrs: ["{k}"]\n', KEYED + f"  public_addrs: {k}\n", KEYED + f'  junk: "{k}"\n',
                 KEYED + f'  junk: {{count_min: "{k}"}}\n'):
        c.section(text)
        r = c.run()
        t.equal(r.returncode, 1, "exit code")
    t.write("config.yml", k + "\n")
    r = c.run()
    t.equal(r.returncode, 1, "the key file as configuration")


@test(secs=2, namespace=False)
def test_mode(t):
    """-test prints the configuration without keys, needs no free port, changes nothing"""
    import socket
    c = Checker(t)
    c.section(KEYED)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    c.section(KEYED, c.head.replace("0.0.0.0, port: 23817", f"127.0.0.1, port: {port}"))
    before = sorted((f, os.stat(t.path(f)).st_mtime_ns) for f in os.listdir(t.dir) if not f.startswith("test"))
    r = c.valid("port in use")
    after = sorted((f, os.stat(t.path(f)).st_mtime_ns) for f in os.listdir(t.dir) if not f.startswith("test"))
    t.equal(after, before, "files")
    t.check(c.keys in r.out, "the printed configuration contains the path of the key file")
    t.check(re.search(r"level=INFO.*Disguise is active.*" + c.key.fingerprint, r.out), "fingerprint in the log line")
    t.check("subsystem=bok" in r.out, "subsystem=bok")


@test(secs=3, namespace=False)
def warnings(t):
    """Every warning of DESIGN 5.7 appears when it should, and only then"""
    c = Checker(t)
    text = {"public": "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered",
            "port": "listen.port 4242 is known as the port of Nebula, use another one",
            "send": 'listen.send_recv_error is not \\"always\\", recovery after a crash takes longer',
            "accept": 'listen.accept_recv_error is not \\"always\\", recovery after a crash takes longer'}

    def case(what, head, *expected, bok=KEYED):
        c.section(bok, head)
        r = c.valid(what)
        lines = [x for x in r.out.splitlines() if "level=WARN" in x and "subsystem=bok" in x]
        for name, w in text.items():
            t.equal(sum(w in x for x in lines), int(name in expected), f"{what}, warning about {name}")
        t.equal(len(lines), len(expected), f"{what}, number of warnings: {lines}")
    h = c.head
    case("no reason", h)
    lh = h.replace("am_lighthouse: false, hosts: [\"10.99.0.10\"]", "am_lighthouse: true")
    case("lighthouse", lh, "public")
    case("lighthouse with public_addrs", lh, bok=KEYED + "  public_addrs: [192.0.2.1]\n")
    case("relay", h + "relay: {am_relay: true}\n", "public")
    case("port", h.replace("23817}", "4242}"), "port")
    for value, warn in (("always", 0), ("never", 1), ("private", 1), ("true", 0), ("yes", 0), ("false", 1), ("no", 1)):
        for name in ("send", "accept"):
            case(f"{name}_recv_error: {value}", h.replace("23817}", f"23817, {name}_recv_error: {value}}}"), *[name] * warn)
    case("everything at once", lh.replace("23817}", "4242, send_recv_error: never, accept_recv_error: never}"), *text)


@test(secs=12)
def zero_values(t):
    """0 and empty lists take effect in one of several files, where Nebula's own merge ignores them"""
    from lab import Lab
    import json
    import time
    lab = Lab(t, "LA")
    a = lab.A
    a.config["bok"] = {"key_file": a.key_path, "padding_max": 0, "junk": {"count_min": 0, "count_max": 0}, "public_addrs": []}
    a.config["punchy"] = {"punch": False}
    a.write()
    bok = {"bok": a.config.pop("bok")}
    t.write("dir/a.yml", json.dumps(a.config))
    t.write("dir/b.yml", json.dumps(bok))
    t.write("dir/c.yml", json.dumps({"logging": {"level": "debug"}}))
    a.config_path, a.write = t.path("dir"), lambda: None
    lab.start()
    t.check(lab.connected(a, lab.L), "the node works with a directory")
    time.sleep(5.5)
    sent = lab.decode(lab.capture.select(src=a.addr))
    packets = [d for _, d in sent if d.form == "packet"]
    t.check(len(packets) >= 3, f"precondition: sealed packets were sent: {len(packets)}")
    t.equal([len(d.padding) for d in packets if d.padding], [], "padding with padding_max 0")
    t.equal(sum(d.form == "decoy" for _, d in sent), 0, "decoys with count_max 0")
