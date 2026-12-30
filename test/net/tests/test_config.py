"""The bok section and the key file: every row of DESIGN 4.4, every limit of 4.2 and 4.3.

Runs "bok -test" as the ordinary user, without namespaces.
"""
import json
import os
import re

import wire
from harness import test
from library import base_config, put
from values import CADENCE, ROUTINES, ROWS, TX_QUEUE

HEAD = """\
pki: {{ca: {0}/ca.crt, cert: {0}/node-alpha.crt, key: {0}/node-alpha.key}}
static_host_map: {{"10.20.30.10": ["192.0.2.10:23817"]}}
lighthouse: {{am_lighthouse: false, hosts: ["10.20.30.10"]}}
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

    def invalid(self, what, text, path=None, line=BOK_LINE + 2):
        """text is the exact message behind "bok: ". LINE stands for the line of the value, of
        an unknown name, or of the name of the section (section 4.4). By default this is the
        line behind key_file. ANY stands for anything."""
        r = self.run(path)
        t = self.t
        t.equal(r.returncode, 1, f"{what}: exit code")
        t.check("Traceback" not in r.err and "goroutine" not in r.err, f"{what}: no crash")
        want = re.escape("bok: " + text.replace("FILE", self.path).replace("KEYS", self.keys))
        want = want.replace("LINE", str(line)).replace("ANY", ".+") + r"\n?"
        t.check(re.fullmatch(want, r.err, re.DOTALL), f"{what}: expected {text!r}, got {r.err.strip()!r}")
        return r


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
        c.invalid(f"{name} as section", "FILE:LINE: bok: must be a mapping", line=BOK_LINE)
    c.section("bok:\n  - 1\n")
    c.invalid("list on the next line", "FILE:LINE: bok: must be a mapping", line=BOK_LINE + 1)
    c.section("bok: {}\n")
    c.invalid("empty mapping", "FILE:LINE: bok.key_file: missing", line=BOK_LINE)
    c.section("bok:\n\n  # comment\n  padding_max: 1\n")
    c.invalid("other options only", "FILE:LINE: bok.key_file: missing", line=BOK_LINE)
    c.section(KEYED + "  keyfile: x\n")
    c.invalid("unknown option", "FILE:LINE: bok.keyfile: unknown option")
    c.section(KEYED + "  keyfile:\n    x\n")
    c.invalid("unknown option, value on the next line", "FILE:LINE: bok.keyfile: unknown option")
    c.section(KEYED + "  plain: true\n")
    c.invalid("an option to run without the disguise", "FILE:LINE: bok.plain: unknown option")
    c.section(KEYED + "  zz: 1\n  aa: 1\n  max_datagram: 1\n")
    c.invalid("the first of two unknown options by alphabet, before wrong values", "FILE:LINE: bok.aa: unknown option", line=BOK_LINE + 3)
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
            c.invalid(f"{full}: {value or 'nothing'}", f"FILE:LINE: bok.{full}: must be an integer", line=line)
        for value in (lo - 1, hi + 1, -(10**9), 10**12, 2**63 - 1, -(2**63), 2**64 - 1):
            c.section(text.format(name, value))
            c.invalid(f"{full}: {value}", f"FILE:LINE: bok.{full}: must be between {lo} and {hi}", line=line)
        c.section(text.format(name, "\n      x"))
        c.invalid(f"{full}: value on the next line", f"FILE:LINE: bok.{full}: must be an integer", line=line + 1)
        # YAML reads numbers beyond 64 bits as floats.
        for value in (2**64, -(2**63) - 1):
            c.section(text.format(name, value))
            c.invalid(f"{full}: {value}", f"FILE:LINE: bok.{full}: must be an integer", line=line)
        for value in (lo, hi):
            # The other end of the range moves along, so that minimum and maximum fit.
            more = ("\n    " + (name.replace("min", "max") if "min" in name else name.replace("max", "min")) + f": {value}"
                    if before else "")
            c.section(text.format(name, str(value) + more) + ("  junk: {size_min: 52, size_max: 100}\n"
                                                              if name == "max_datagram" else ""))
            c.valid(f"{full}: {value}")
    for value, wrong in (("5", "a string"), ("", "a string"), ("[a]", "a string"), ("{a: b}", "a string"), ("true", "a string")):
        c.section(f"bok:\n  key_file: {value}\n")
        c.invalid(f"key_file: {value}", f"FILE:LINE: bok.key_file: must be {wrong}", line=BOK_LINE + 1)
    for value in ("keys", "./keys", "~/keys", '""'):
        c.section(f"bok:\n  key_file: {value}\n")
        c.invalid(f"key_file: {value}", "FILE:LINE: bok.key_file: must be an absolute path", line=BOK_LINE + 1)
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
        c.section(KEYED + "  junk:\n    " + text.replace(", ", "\n    ") + "\n")
        c.invalid(f"{text}, in lines of their own", f"FILE:LINE: bok.junk: {what}_min is above {what}_max")
    c.section(KEYED + "  max_datagram: 600\n  junk: {size_max: 601}\n")
    c.invalid("size above max_datagram", "FILE:LINE: bok.junk.size_max: must be between 52 and 600", line=BOK_LINE + 3)
    for text in ("count_min: 0, count_max: 0", "count_min: 5", "count_max: 2", "size_min: 512", "size_max: 64"):
        c.section(KEYED + f"  junk: {{{text}}}\n")
        c.valid(text)
    c.section("bok:\n  junk: 1\n  padding_max: x\n  max_datagram: x\n  public_addrs: x\n  key_file: x\n")
    for back, (option, fixed) in enumerate((("key_file: must be an absolute path", "key_file: /x"), ("public_addrs: must be a list", "public_addrs: []"),
                          ("max_datagram: must be an integer", "max_datagram: 1000"), ("padding_max: must be an integer", "padding_max: 0"),
                          ("junk: must be a mapping", "junk: {}"))):
        # The options stand in the file in the opposite order.
        c.invalid("the first error in the order of the table", f"FILE:LINE: bok.{option}", line=BOK_LINE + 5 - back)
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
        r = c.invalid(f"entry {bad[:20]!r}", "FILE:LINE: bok.public_addrs: entry 2 is not an address or address:port",
                      line=BOK_LINE + 4)
        t.check(not bad.strip() or len(bad) < 8 or bad not in r.err, "the value is not printed")
    for bad in ("5", "null", "~", "[192.0.2.1]", "{a: b}", "1.5", "true", "2026-01-01"):
        c.section(KEYED + f'  public_addrs: ["192.0.2.1", {bad}]\n')
        c.invalid(f"entry of another type: {bad}", "FILE:LINE: bok.public_addrs: entry 2 is not an address or address:port")
    dynamic = c.head.replace("port: 23817}", "port: 0}")
    unset = c.head.replace(", port: 23817}", "}")
    for name, head in (("listen.port 0", dynamic), ("no listen.port", unset),
                       ("listen.port 65536, which is 0 in 16 bits", c.head.replace("23817}", "65536}"))):
        c.section(KEYED + '  public_addrs: ["192.0.2.1:5", "192.0.2.1"]\n', head)
        c.invalid(name, "FILE:LINE: bok.public_addrs: entry 2 has no port and listen.port is 0")
        c.section(KEYED + '  public_addrs:\n    - 192.0.2.1:5\n    - 192.0.2.1:6\n    - 192.0.2.1\n', head)
        c.invalid(f"{name}, third line", "FILE:LINE: bok.public_addrs: entry 3 has no port and listen.port is 0", line=BOK_LINE + 5)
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
    # What Kubernetes makes of a ConfigMap: each file is reachable under several names.
    t.write("map/..2026_01_01/node.yml", c.head)
    t.write("map/..2026_01_01/bok.yml", section)
    os.symlink("..2026_01_01", t.path("map/..data"))
    for name in ("node.yml", "bok.yml"):
        os.symlink(f"..data/{name}", t.path(f"map/{name}"))
    c.valid("ConfigMap with symbolic links", t.path("map"))
    os.link(t.path("map/..2026_01_01/bok.yml"), t.path("map/hard-link.yml"))
    c.valid("one file with two names, not only links to it", t.path("map"))
    t.write("map/zz.yml", section)
    r = c.run(t.path("map"))
    t.check(r.returncode == 1 and "bok section in more than one file: " in r.err and t.path("map/zz.yml") in r.err,
            f"a copy is another file: {r.err!r}")
    os.mkfifo(t.path("pipe"), 0o600)
    os.symlink(t.path("pipe"), t.path("link-to-pipe"))
    for name in (t.path("pipe"), t.path("link-to-pipe"), "/dev/null"):
        c.invalid("a pipe or device, must not block", f"{name}: not a regular file or directory", name)
        r = t.run(t.bok, "-config", name, timeout=10)
        t.equal((r.returncode, r.err), (1, f"bok: {name}: not a regular file or directory\n"), f"{name} without -test")
    c.section(KEYED + "---\nbok: 5\n")
    c.valid("only the first document counts")
    c.section("---\n" + KEYED)
    c.invalid("section in the second document", "no bok section in FILE")
    c.section("x: &all\n  key_file: {keys}\n  padding_max: 7\nbok:\n  <<: *all\n  max_datagram: 1000\n")
    c.valid("merge key")
    c.section("x: &all\n  key_file: {keys}\n  padding_max: 7000\nbok:\n  <<: *all\n")
    c.invalid("merge key with a wrong value", "FILE:LINE: bok.padding_max: must be between 0 and 1024", line=BOK_LINE + 2)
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


def hidden(t, what, text, expected=False, body=None):
    """After bok1: nothing but (hidden) may follow, not even the first characters of the key.
    body is a key without prefix. The YAML decoder may quote 7 characters of it (section 4.4)."""
    if body:
        low = text.lower()
        pieces = [body[i:i + 8] for i in range(len(body) - 7) if body[i:i + 8].lower() in low]
        t.check(not pieces, f"{what}: pieces of a key were printed, up to {len(pieces) + 7} characters")
        if expected:
            t.check("(hidden)" in text, f"{what}: the output shows that a key was hidden: {text[-300:]!r}")
        return
    t.equal(sorted(set(re.findall(r"bok1:(?!\(hidden\)).{0,2}", text))), [], f"{what}: a part of a key was printed")
    if expected:
        t.check("bok1:(hidden)" in text, f"{what}: the output shows that a key was hidden: {text[-300:]!r}")


def misplaced(k, keyed):
    """Configurations with a key in the wrong place: name, text of the section, and whether
    the YAML decoder is known to quote it. k may be a key without prefix as well."""
    return [("as section", f"bok: {k}\n", False), ("list as section", f'bok: ["{k}"]\n', False),
            ("key instead of file", f"bok:\n  key_file: {k}\n", False), ("list as key_file", f'bok:\n  key_file: ["{k}"]\n', False),
            ("unknown option", keyed + f"  key: {k}\n", False), ("name of an option", keyed + f"  {k}: 1\n", False),
            ("split name", keyed + f"  {k[:4]}: {k[5:]}\n", False), ("number", keyed + f"  padding_max: {k}\n", False),
            ("address", keyed + f'  public_addrs: ["{k}"]\n', False), ("instead of the list", keyed + f"  public_addrs: {k}\n", False),
            ("junk", keyed + f'  junk: "{k}"\n', False), ("count", keyed + f'  junk: {{count_min: "{k}"}}\n', False),
            ("template", f"bok: {{{{ {k} }}}}\n", True), ("template as value", f"bok:\n  key_file: {{{{ {k} }}}}\n", True),
            ("line of its own", f"{k}\n", False), ("name in the root", f"{k}: 1\n" + keyed + f"{k}: 2\n", True),
            ("name twice", keyed + f"  {k}: 1\n  {k}: 1\n", True), ("tag", keyed + f"  padding_max: !{k} 5\n", False),
            ("alias", keyed + f"  junk: *{k}\n", False), ("not closed", keyed + f'  junk: "{k}\n', False),
            ("key file as name", f'bok:\n  key_file: "/{k}"\n', True)]


@test(secs=4, namespace=False)
def misplaced_keys(t):
    """A network key in any wrong place is hidden in every output"""
    c = Checker(t)
    k = c.key.text
    keyed = KEYED.replace("{keys}", c.keys)
    for name, text, quoted in misplaced(k, keyed):
        c.section(text)
        r = c.run()
        t.equal(r.returncode, 1, f"{name}: exit code")
        t.check(r.err.startswith("bok: "), f"{name}: message on stderr")
        hidden(t, name, r.out + r.err, quoted)
    t.write("config.yml", k + "\n")
    hidden(t, "the key file as configuration", c.run().err)
    # Nebula's own options. -test prints the whole configuration.
    for name, head in (("tun.dev", c.head.replace("disabled: true", f'disabled: true, dev: "{k}"')),
                       ("unknown section", c.head + f"network_key: {k}\n"), ("name of a section", c.head + f"{k}: {k}\n"),
                       ("JSON log", c.head + f"logging: {{format: json}}\nextra: [{k}, {{a: {k}}}]\n")):
        c.section(KEYED, head)
        r = c.valid(name)
        hidden(t, name, r.out, True)
    for name, line in (("log level", f"logging: {{level: {k}}}\n"), ("log format", f"logging: {{format: {k}}}\n"),
                       ("certificate", f"pki: {{ca: /{k}, cert: /{k}, key: /{k}}}\n")):
        c.section(KEYED, re.sub(r"(?m)^pki:.*\n", "", c.head) + line if name == "certificate" else c.head + line)
        r = c.run()
        t.equal(r.returncode, 1, f"{name}: exit code")
        hidden(t, name, r.out + r.err, True)
    for args in ([k], ["-" + k], ["-test", k], ["-config", "/" + k], ["keygen", k], ["ctl", "-" + k], ["ctl", "-socket", "/" + k, "version"],
                 ["ctl", "-config", "/" + k, "version"], ["-config", "/" + k, "ctl", "version"]):
        r = t.run(t.bok, *args)
        t.equal(r.returncode, 1, "exit code with a key as argument")
        hidden(t, "a key as argument", r.out + r.err)


@test(secs=4, namespace=False)
def bare_keys(t):
    """A key without its prefix is hidden as well"""
    c = Checker(t)
    keyed = KEYED.replace("{keys}", c.keys)
    for _ in range(4):  # other characters, with + and / in other places
        key = t.add_key(wire.Key())
        k = key.text[5:]
        for name, text, quoted in misplaced(k, keyed):
            if name == "split name":
                continue
            c.section(text)
            r = c.run()
            t.equal(r.returncode, 1, f"{name}: exit code")
            hidden(t, name, r.out + r.err, quoted, k)
        for name, line in (("value", f"extra: {k}\n"), ("list", f"extra: [{k}, {k}]\n"), ("name", f"{k}: 1\n"),
                           ("text around it", f'extra: "key={k}, end"\n'), ("several lines", f'extra: "a\\n{k}\\nb"\n'),
                           ("JSON log", f"logging: {{format: json}}\nextra: {{a: {k}}}\n")):
            c.section(KEYED, c.head + line)
            hidden(t, f"{name} in the printed configuration", c.valid(name).out, True, k)
        # Not as a flag: the parser cuts off the = and prints the rest, see test/README.md.
        for args in ([k], ["-config", k], ["ctl", "-socket", k, "version"]):
            r = t.run(t.bok, *args, cwd=t.dir)
            hidden(t, "a bare key as argument", r.out + r.err, False, k)


# Nebula cuts, splits or changes these values before it prints them in an error or the log.
SPLIT = ("preferred_ranges", "logging.level", "logging.format", "listen.host", "tun.dev", "tun.routes", "tun.unsafe_routes",
         "lighthouse.hosts", "lighthouse.advertise_addrs", "lighthouse.local_allow_list", "lighthouse.remote_allow_list",
         "lighthouse.calculated_remotes", "static_host_map", "static_map.network", "static_map.cadence", "relay.relays", "punchy.delay",
         "firewall.inbound", "firewall.outbound", "firewall.conntrack.tcp_timeout", "handshakes.try_interval", "cipher", "pki.blocklist",
         "pki.initiating_version", "listen.send_recv_error", "stats.type", "sshd.listen", "local_api.control.group", "local_range")


def in_every_option(base, secret):
    """The secret as value of many options of Nebula, in every structure."""
    rule = {"port": secret, "proto": "tcp", "host": "any"}
    for option in SPLIT:
        for value in (secret, [secret], {secret: secret}, {secret: True}, [{"route": secret, "via": secret, "mtu": 1300}], [rule],
                      [{**rule, "port": "1", "proto": secret}], [{**rule, "port": "1", "host": "any", "cidr": secret}], {"interfaces": {secret: True}},
                      f"{secret}:4242", [f"{secret}:4242", f"192.0.2.1/{secret}"], {"10.20.30.77": [secret]}, {"10.20.30.77": [f"{secret}:5"]},
                      {"10.20.30.0/24": [{"mask": secret, "port": 5}]}):
            if option == "local_api.control.group" and value != secret:
                continue
            # Behind a slash, a key without = is not recognised as a word of 43 characters (section 4.4).
            if isinstance(value, list) and value[-1] == f"192.0.2.1/{secret}" and not secret.endswith("="):
                continue
            yield f"{option}: {str(value).replace(secret, 'KEY')}", put(base, option, value)


def awkward_key(t):
    """A key that contains slashes and plus signs in many places, where values are split. Without
    a digit it would not be recognised if prefix and = are missing (section 4.4)."""
    raw = wire.base64.b64decode("A1b/C2d+E3f/G4h+I5j/K6l+M7n/O8p+Q9r/S0t+UvE=")
    return t.add_key(wire.Key(raw[:-1] + os.urandom(1)))


@test(secs=4, namespace=False)
def more_forms_of_keys(t):
    """Keys without prefix and =, and keys that begin like an address, are hidden, similar words are not"""
    c = Checker(t)

    def printed(text):
        c.section(KEYED, c.head + f"extra: {json.dumps(text, ensure_ascii=False)}\n")
        return c.valid("configuration").out
    word = "aB3" + "x/Y+z" * 8          # 43 characters with all kinds of letters and a digit
    t.equal(len(word), 43, "length of the word")
    for what, text in (("word", word), ("in a sentence", f"the key {word} is here"), ("quoted", f"'{word}'"), ("behind a colon", f"key:{word}")):
        out = printed(text)
        t.check(word not in out and "(hidden)" in out, f"hidden, {what}")
    for what, text in (("no digit", word.replace("3", "c")), ("no upper case letter", word.lower()), ("no lower case letter", word.upper()),
                       ("42 characters", word[:-1]), ("44 characters", word + "z"), ("behind =", "=" + word), ("before _", word + "_"),
                       ("behind -", "-" + word), ("before .", word + ".x"), ("path", "/" + word[1:]), ("SSH fingerprint", "SHA256:" + word),
                       ("fingerprint of a certificate", "0123456789abcdef" * 4)):
        t.check(text in printed(text), f"not hidden, {what}")
    for text in ("bok1:4000", "bok1:1", "bok1:65535"):
        t.check(text in printed(text), f"{text} is an address")
        t.check(text in printed(f"server {text}, or"), f"{text} in a sentence")
    for text in ("bok1:123456", "bok1:40x0", "bok1:abc", "bok1:4000/x", "bokstate1:AAAA"):
        t.check(text not in printed(text), f"{text} is hidden")
    # The YAML decoder shows 7 characters, which can look like an address.
    key = t.add_key(wire.Key(wire.base64.b64decode("12345" + "aB+" * 12 + "xY=")))
    for section in (f"bok: {{{{ {key.text} }}}}\n", f"bok: [{key.text}\n", KEYED + f"  junk: {key.text}\n", f"{key.text}\n"):
        c.section(section)
        r = c.run()
        t.check("bok1:1" not in r.out + r.err, f"the beginning of a key with digits: {r.err[:200]!r}")
    # Invisible characters and those that change the direction of text.
    for name, char in (("zero width space", "\u200b"), ("right to left override", "\u202e"), ("isolate", "\u2066"), ("byte order mark", "\ufeff"),
                       ("soft hyphen", "\u00ad"), ("tag", "\U000e0041")):
        r = t.run(t.bok, "-config", f"/none/a{char}b")
        t.check(char not in r.err and "a\ufffdb" in r.err, f"{name} in an error: {r.err!r}")
        t.check(char not in printed(f"a{char}b"), f"{name} in the printed configuration")


@test(secs=20, cost=2)
def split_keys(t):
    """Keys in options that Nebula splits or changes before it quotes them: no piece is printed"""
    c = Checker(t)
    key = awkward_key(t)
    base = base_config(pki={"ca": f"{t.pki}/ca.crt", "cert": f"{t.pki}/node-alpha.crt", "key": f"{t.pki}/node-alpha.key"},
                       tun={"disabled": True}, bok={"key_file": c.keys}, logging={"level": "debug"})
    refused = 0
    for text in (key.text, key.text[5:], key.text[5:-1]):
        for name, config in in_every_option(base, text):
            t.write("config.yml", json.dumps(config))
            r = c.run()
            refused += r.returncode != 0
            t.check(r.returncode in (0, 1) and "goroutine " not in r.out + r.err, f"{name}: no crash")
            hidden(t, name, r.out + r.err, False, key.text[5:])
    t.note(refused=refused)
    t.check(refused > 100, "precondition: many of these values are errors, which quote them")


@test(secs=6, namespace=False)
def nothing_else_hidden(t):
    """Certificates, PEM blocks and SSH keys in the printed configuration stay complete"""
    import base64
    c = Checker(t)

    def printed(head):
        """The configuration as Nebula prints it, without the escaped line breaks and indentation."""
        c.section(KEYED, head)
        return re.sub(r"\\n *", "\n", c.valid("configuration").out)
    lengths = set()
    for n in range(48):  # the last line of a PEM block then has every possible length
        for f in ("x.crt", "x.key"):
            if os.path.exists(t.path(f)):
                os.unlink(t.path(f))
        r = t.run(t.bok_cert, "sign", "-ca-crt", f"{t.pki}/ca.crt", "-ca-key", f"{t.pki}/ca.key", "-name", "n" * (n + 1),
                  "-networks", "10.20.30.1/24", "-out-crt", t.path("x.crt"), "-out-key", t.path("x.key"))
        t.need(r.returncode == 0, f"bok-cert sign: {r.err}")
        with open(t.path("x.crt")) as f:
            pem = f.read().strip()
        lengths.add(len(pem.splitlines()[-2]))
        head = re.sub(r"cert: [^,]+", lambda _: "cert: " + repr_yaml(pem), c.head).replace(f"{t.pki}/node-alpha.key", t.path("x.key"))
        t.check(pem in printed(head), f"certificate with a name of {n + 1} characters is complete")
    t.note(lengths_of_last_line=sorted(lengths))
    t.check(44 in lengths, "precondition: a last line of 44 characters, as long as a key")
    ssh = [f"ssh-ed25519 {base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 ' + os.urandom(32)).decode()} a@example.com",
           "ecdsa-sha2-nistp256 " + base64.b64encode(b"\0\0\0\x13ecdsa-sha2-nistp256\0\0\0\x08nistp256\0\0\0A" + os.urandom(65)).decode(),
           "ssh-rsa " + base64.b64encode(b"\0\0\0\x07ssh-rsa\0\0\0\x03\1\0\1\0\0\1\1" + os.urandom(257)).decode()]
    t.check(any(x.endswith("=") for x in ssh), "precondition: an SSH key that ends with =")
    out = printed(c.head + "sshd: {enabled: false, authorized_users: [{user: a, keys: [" + ", ".join(repr_yaml(x) for x in ssh) + "]}]}\n")
    for x in ssh:
        t.check(x in out, f"public key is complete: {x[:24]}")
    others = {"sha256": os.urandom(32).hex(), "43 characters without =": "a" * 43, "42 characters and =": "b" * 42 + "=",
              "text": "a normal sentence = with an equals sign", "path": "/srv/" + "c" * 60}
    out = printed(c.head + "extra: {" + ", ".join(f"k{i}: {repr_yaml(x)}" for i, x in enumerate(others.values())) + "}\n")
    for name, x in others.items():
        t.check(x in out, f"not a key: {name}")


def repr_yaml(text):
    return '"' + text.replace("\n", "\\n") + '"'


@test(secs=4)
def refused_values(t):
    """Values that would end the node are errors at the start, the nearest sensible ones are accepted"""
    c = Checker(t)
    names = {"10.20.30.10": ["node.example.com:23817"]}
    base = base_config(pki={"ca": f"{t.pki}/ca.crt", "cert": f"{t.pki}/node-alpha.crt", "key": f"{t.pki}/node-alpha.key"},
                       tun={"disabled": True}, bok={"key_file": c.keys})

    def use(config):
        t.write("config.yml", json.dumps(config))
    for row in [*ROWS, TX_QUEUE, *ROUTINES, CADENCE]:
        option, text, bad, good = row
        config = {**base, "static_host_map": names} if row is CADENCE else base
        for v in good:
            use(put(config, option, v))
            c.valid(f"{option}: {v}")
        for v in bad:
            use(put(config, option, v))
            for args in (["-test"], []):
                r = t.run(t.bok, *args, "-config", c.path, timeout=20)
                t.equal((r.returncode, r.err), (1, f"bok: {option}: {text}\n"), f"{option}: {v}, {args}")
    # One reader for each device queue and socket is the least.
    none = put(put(base, "tun.routines", 0), "listen.routines", 0)
    for config in (none, put(none, "listen.routines", -1), put(none, "routines", 0)):
        use(config)
        r = c.run()
        t.equal((r.returncode, r.err), (1, "bok: tun.routines: must be at least 1\n"), "no routine at all")
    use(put(none, "routines", 2))
    c.valid("routines overrides the others")
    # Conditions that are not met.
    use(put(base, "static_map.cadence", "0s"))
    c.valid("static_map.cadence without names")
    use(put({**base, "tun": {}}, "tun.tx_queue", -1))
    c.valid("tun.tx_queue with a device")
    for name in ("namespace", "subsystem"):
        c.section(KEYED, c.head + f"stats: {{type: prometheus, listen: 127.0.0.1:0, interval: 10s, path: /m, {name}: !!binary gICA}}\n")
        r = c.run()
        t.equal((r.returncode, r.err), (1, f"bok: stats.{name}: not valid UTF-8\n"), f"stats.{name}")
        c.section(KEYED, c.head + f"stats: {{type: prometheus, listen: 127.0.0.1:0, interval: 10s, path: /m, {name}: caf\u00e9}}\n")
        c.valid(f"stats.{name} with other letters")


@test(secs=4, namespace=False)
def private_keys(t):
    """Private keys of all kinds in the configuration are hidden as a whole, in every output"""
    from test_lib_node import planted
    c = Checker(t)
    kinds = planted(t)
    with open(f"{t.pki}/node-alpha.key") as f:
        own = t.add_pem("key of the node", f.read())
    c.section(KEYED, c.head.replace(f"{t.pki}/node-alpha.key", json.dumps(own)))
    for name, head in (("pki.key, text log", ""), ("pki.key, JSON log", "logging: {format: json}\n")):
        c.section(KEYED, head + c.head.replace(f"{t.pki}/node-alpha.key", json.dumps(own)))
        out = c.valid(name).out
        t.check("(private key hidden)" in out, f"{name}: a key was hidden")
        t.check("PRIVATE KEY-----" not in out, f"{name}: the lines around it are hidden too")
    for name, secret in kinds.items():
        if "-----BEGIN" not in secret:
            continue
        quoted = json.dumps(secret)
        for where, text in (("unknown section", f"extra: {quoted}\n"), ("deep inside", f"extra: {{a: [1, {{b: {quoted}}}]}}\n"),
                            ("sshd.host_key", f"sshd: {{enabled: false, host_key: {quoted}}}\n")):
            c.section(KEYED, c.head + text)
            r = c.run()
            t.check("PRIVATE KEY-----" not in r.out + r.err, f"{name} as {where}: no trace of the block")
            t.check(name.endswith("missing") or "(private key hidden)" in r.out + r.err, f"{name} as {where}: shows that a key was hidden")
        for where, text in (("bok", f"bok: {quoted}\n"), ("option", KEYED + f"  junk: {quoted}\n"), ("name", KEYED + f"  {quoted}: 1\n"),
                            ("template", f"bok: {{{{ {quoted} }}}}\n"), ("twice", f"{quoted}: 1\n{quoted}: 2\n"), ("raw text", secret),
                            ("log level", KEYED + f"logging: {{level: {quoted}}}\n")):
            c.section(text)
            r = c.run()
            t.equal(r.returncode, 1, f"{name}, {where}: exit code")
    # Behind a key everything else must still be there.
    c.section(KEYED, c.head + f"a_key: {json.dumps(kinds['SSH key'])}\nz_last: behind-the-key\n")
    out = c.valid("text behind a key").out
    t.check("behind-the-key" in out, "what follows a complete block is not hidden")


@test(secs=2, namespace=False)
def stats_path(t):
    """An invalid stats.path, which would crash Nebula later, is an error at the start"""
    c = Checker(t)
    stats = "stats: {{type: prometheus, listen: 127.0.0.1:0, interval: 10s, path: {}}}\n"
    for path in BAD_STATS_PATHS:
        c.section(KEYED, c.head + stats.format(repr_yaml(path)))
        for args in (["-test"], []):
            r = t.run(t.bok, *args, "-config", c.path, timeout=10)
            t.equal((r.returncode, r.err), (1, "bok: stats.path: not a valid path\n"), f"path {path!r}, {args}")
    for path in ("/metrics", "/", "/a/b"):
        c.section(KEYED, c.head + stats.format(repr_yaml(path)))
        c.valid(f"path {path!r}")


# No leading slash, wildcards that are open or used twice, a method that is none.
BAD_STATS_PATHS = ("metrics", "/a{", "/{x}/{x}", "GET  x")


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


@test(secs=4)
def warnings(t):
    """Every warning of DESIGN 5.7 appears when it should, and only then"""
    # In a namespace, so that no name is really looked up.
    c = Checker(t)
    text = {"public": "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered",
            "port": "listen.port 4242 is known as the port of Nebula, use another one",
            "send": 'listen.send_recv_error is not \\"always\\", recovery after a crash takes longer',
            "names": "static_host_map contains host names, their DNS queries are not disguised",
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
    lh = h.replace("am_lighthouse: false, hosts: [\"10.20.30.10\"]", "am_lighthouse: true")
    case("lighthouse", lh, "public")
    case("lighthouse with public_addrs", lh, bok=KEYED + "  public_addrs: [192.0.2.1]\n")
    case("relay", h + "relay: {am_relay: true}\n", "public")
    for value, warn in (('"node.example.com:23817"', 1), ('"192.0.2.10:23817", "node.example.com:23817"', 1), ('"localhost:23817"', 1),
                        ('"192.0.2.10:23817", "[2001:db8::1]:23817"', 0)):
        case(f"static_host_map: {value}", h.replace('"192.0.2.10:23817"', value), *["names"] * warn)
    case("port beyond 16 bits", h.replace("23817}", f"{65536 + 4242}}}"), "port")
    case("port", h.replace("23817}", "4242}"), "port")
    for value, warn in (("always", 0), ("never", 1), ("private", 1), ("true", 0), ("yes", 0), ("false", 1), ("no", 1)):
        for name in ("send", "accept"):
            case(f"{name}_recv_error: {value}", h.replace("23817}", f"23817, {name}_recv_error: {value}}}"), *[name] * warn)
    case("everything at once", lh.replace('"192.0.2.10:23817"', '"node.example.com:23817"').replace("23817}", "4242, send_recv_error: never, accept_recv_error: never}"), *text)


@test(secs=12)
def zero_values(t):
    """0 and empty lists take effect in one of several files, where Nebula's own merge ignores them"""
    from lab import Lab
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
