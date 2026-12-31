"""Groups of certificates (DESIGN 16.1 to 16.3): how the library and bok-names show them, that the firewall still uses the
real ones, and the warning about a phone without groups."""
import json
import os
import re
import time

import enroll
import names
import size
import wire
from enroll import Authority, to_text
from harness import test
from lab import Lab
from library import Host, base_config, put
from names import DAY, MAX_LIST, pack_list, stored_text
from phone import Beacon, Phone
from test_cli import controls
from test_enroll import Phone as Device
from test_invite import Office, table
from test_names import CA as NET_CA
from test_names import House, Net, entries_of, unwrapped
from test_names_node import supported
from test_size import CA, SIXTY, Signer, comparable, make, pem_key, program_config, tested

MARK, any_make = "\ufffd", make
UMLAUT = "\u00e4"


def short_ones(count):
    return [f"{i:x}" for i in range(count)]


def rows(t):
    """What, groups in the certificate, groups as shown, groups_cut. First the table of section 16.1."""
    key = t.add_key(wire.Key()).text
    private = t.add_pem("node key", enroll.to_pem("NEBULA X25519 PRIVATE KEY", os.urandom(32)))
    yield from (("no groups", [], [], False), ("two groups", ["phones", "family"], ["phones", "family"], False), ("64 characters", [UMLAUT * 64], [UMLAUT * 64], False),
                ("65 characters", [UMLAUT * 65], [UMLAUT * 64], True), ("a line break", ["a\nb"], [f"a{MARK}b"], True), ("a space at the end", ["x "], [f"x{MARK}"], True), ("a network key", [key], ["bok1:(hidden)"], True),
                ("the sign itself", [MARK], [MARK], False), ("256 groups", short_ones(256), short_ones(256), False), ("257 groups", short_ones(257), short_ones(256), True))
    yield from (("equal ones and their order", ["b", "a", "b"], ["b", "a", "b"], False), ("a tab", ["a\tb"], [f"a{MARK}b"], True), ("a space at the beginning", [" x"], [f"{MARK}x"], True), ("a space inside", ["x y"], ["x y"], False), ("65 characters, number 64 is a space", ["y" * 63 + " z"], ["y" * 63 + MARK], True),
                ("a combining mark at the beginning", ["\u0301a"], [f"{MARK}a"], True), ("a combining mark inside", ["e\u0301"], ["e\u0301"], False), ("from right to left", ["\u202eabc"], [f"{MARK}abc"], True),
                ("letters written from right to left", ["\u0627\u0644"], ["\u0627\u0644"], False), ("an invisible character", ["a\u200bb"], [f"a{MARK}b"], True), ("an escape sequence", ["\x1b[31mred"], [f"{MARK}[31mred"], True),
                ("a no-break space", ["a\u00a0b"], [f"a{MARK}b"], True), ("the empty Braille cell", ["a\u2800b"], [f"a{MARK}b"], True), ("a zero byte", ["a\0b"], [f"a{MARK}b"], True), ("invalid UTF-8", ["a\udcffb"], [f"a{MARK}b"], True),
                ("64 characters of 4 bytes", ["\U0001F600" * 64], ["\U0001F600" * 64], False), ("only the second one is long", ["x", "y" * 65], ["x", "y" * 64], True), ("characters of JSON and HTML", ['<&>"\\'], ['<&>"\\'], False),
                ("a private key", [private], [f"(private key hidden){MARK}"], True), ("a private key without line breaks", [private.replace("\n", "")], None, True), ("a key without its prefix", [key[5:]], ["(hidden)"], True),
                ("an invitation", [to_text("bokinv", os.urandom(50))], ["bokinv1:(hidden)"], True), ("the state of an enrolment", [to_text("bokstate", os.urandom(50))], ["bokstate1:(hidden)"], True),
                ("the 257th group is long", [*short_ones(256), "y" * 65], short_ones(256), True))


@test(secs=4, library=True)
def check(t):
    """bok_check: groups and groups_cut for each row of the table, also while the names are switched off, and with both versions"""
    host, key, node = Host(t), t.add_key(wire.Key()).text, os.urandom(32)

    def certificate(what, *certs, config=None):
        r = host.check(json.dumps(config or base_config()), key, json.dumps({"ca": CA.cert.pem, "cert": "".join(c.pem for c in certs), "key": pem_key(t, node)}))
        t.check("error" not in r, f"{what}: the certificate is accepted: {str(r)[:300]}")
        return r.get("certificate", {})

    def shown(c):
        return c.get("groups", "missing"), c.get("groups_cut", "missing")
    for what, groups, want, cut in rows(t):
        got = shown(certificate(what, make(groups, node=node)))
        if want is None:
            t.check(got[1] is True and "KEY" not in str(got[0]), f"{what}: {got}")
        else:
            t.equal(got, (want, cut), what)
    # An empty group can only be read in version 1, Nebula refuses it in version 2. Version 1 always contains valid UTF-8.
    for groups, want in (([], []), (["", "x"], ["", "x"]), (["phones", "a\nb"], ["phones", f"a{MARK}b"])):
        t.equal(shown(certificate("version 1", make(groups, node=node, version=1))), (want, want != groups), f"version 1 with {groups}")
    one, two = make(["one", "x" * 70], node=node, version=1), make(["two"], node=node)
    for order in ((one, two), (two, one)):
        t.equal(shown(certificate("both versions", *order)), (["two"], False), "certificates of both versions: those of version 2")
    c = certificate("names switched off", make(["phones"], node=node), config=put(base_config(), "bok_names", {"enabled": False}))
    t.equal(shown(c), (["phones"], False), "names switched off")
    t.equal(list(c), ["name", "not_before", "not_after", "fingerprint", "groups", "groups_cut"], "fields of certificate and their order")
    v = host.json("bok_version")
    # update came with 1.3.0, see updates.version.
    t.equal((v["interface"], sorted(set(v) - {"update"})), (1, ["bok", "enroll", "interface", "invite", "names", "nebula"]), "bok_version stays as it is")


# --- entries of bok_names ---

def people(ca=CA):
    """Certificates for each kind of entry. Returns them and the groups that each entry must show, by fingerprint."""
    def make(*args, **options):
        return any_make(*args, ca=ca, **options)
    c = {"none": make([], ["10.20.30.20/24"], "none.bok"), "some": make(["servers", "backup"], ["10.20.30.21/24"], "some.bok"), "expired": make(["old"], ["10.20.30.22/24"], "expired.bok", days=(-300, -5)),
         "cam one": make(["left"], ["10.20.30.23/24"], "cam.bok"), "cam two": make(["right"], ["10.20.30.24/24"], "cam.bok"), "former": make(["before", "both"], ["10.20.30.25/24"], "renewed.bok", days=(-50, 100)),
         "renewed": make(["after", "both"], ["10.20.30.25/24"], "renewed.bok"), "other zone": make(["lab"], ["10.20.30.26/24"], "desk.lab"), "strange": make(["a\nb", "y" * 65], ["10.20.30.27/24"], "strange.bok"),
         "version 1": make(["first"], ["10.20.30.28/24"], "old.bok", version=1), "many": make(short_ones(300), ["10.20.30.29/24"], "many.bok")}
    want = {x.fingerprint.hex(): (x.groups, False) for k, x in c.items() if k != "former"}
    want[c["strange"].fingerprint.hex()] = [f"a{MARK}b", "y" * 64], True
    want[c["many"].fingerprint.hex()] = short_ones(256), True
    return list(c.values()), want


def judge_entries(t, where, entries, want, own=()):
    """The groups of all entries. own contains further certificates with their groups."""
    got = {e["fingerprint"]: (e.get("groups", "missing"), e.get("groups_cut", "missing")) for e in entries if e["certificate"] is not None}
    want = {**want, **{c.fingerprint.hex(): (c.groups, False) for c in own}}
    t.equal(sorted(got), sorted(want), f"{where}: certificates with an entry")
    label = {e["fingerprint"]: f"{e['certificate']} {e['problem'] or ''}" for e in entries}
    for f in want:
        t.equal(got.get(f), want[f], f"{where}: groups of {label.get(f)}")
    fixed = [e for e in entries if e["certificate"] is None]
    t.equal([(e.get("groups", "missing"), e.get("groups_cut", "missing")) for e in fixed], [(None, None)] * 1, f"{where}: the fixed name")
    t.equal({tuple(e)[1:5] for e in entries}, {("certificate", "fingerprint", "groups", "groups_cut")}, f"{where}: place of the fields")


@test(secs=3, library=True)
def hosts(t):
    """bok_names with arguments: groups of every kind of entry, and only those of the renewed certificate"""
    host, node = Host(t), os.urandom(32)
    config = json.dumps({**base_config(), "bok_names": {"hosts": {"printer": "192.0.2.10"}}})
    pki = json.dumps({"ca": CA.cert.pem, "cert": make(["phones"], node=node).pem})
    certs, want = people()
    r = host.json("bok_names", config, pki, stored_text([("10.20.30.10", pack_list(certs))]))
    t.need("error" not in r, f"accepted: {str(r)[:200]}")
    judge_entries(t, "bok_names", r["hosts"], want)
    t.equal({e["problem"] for e in r["hosts"]}, {None, "expired", "ambiguous", "dots"}, "precondition: kinds of entries")


@test(secs=6, library=True)
def running(t):
    """bok_names of a running node and after its end, and a renewal with other groups while it runs"""
    net = Net(t, "A", library="A")
    net.certify(net.lab.A, "phone.bok", ["10.20.30.1/24"])
    supported(t, net.lab.A.launch())
    certs, want = people(NET_CA)
    b = Beacon(net, 10, certs)
    p = Phone(t, net, [b], bok_names={"hosts": {"printer": "192.0.2.10"}}).start(app=False)
    t.need(t.wait(lambda: p.states() == ["current"], 5, "the list"), "the list has arrived")
    judge_entries(t, "running", p.result()["hosts"], want, [b.cert])
    p.stop()
    judge_entries(t, "after the end", p.host.json("bok_names", None, None, None)["hosts"], want, [b.cert])
    new = make(["changed"], ["10.20.30.21/24"], "some.bok", days=(-1, 300), ca=NET_CA)
    b.serve(*certs, new)
    p.start(app=False)
    t.need(t.wait(lambda: p.states() == ["current"], 5, "the second list"), "the second list has arrived")
    of = {f: g for f, g in want.items() if f != certs[1].fingerprint.hex()}
    judge_entries(t, "after a renewal", p.result()["hosts"], {**of, new.fingerprint.hex(): (["changed"], False)}, [b.cert])


@test(secs=6, previous=True)
def command(t):
    """bok ctl bok-names: the JSON form has the groups, the text form is that of 1.1.0"""
    if not t.release_110:
        t.skip("there is no tag v1.1.0 to build that version from")
    certs, want = people(NET_CA)
    h = House(t, certs, options={"bok_names": {"hosts": {"printer": "192.0.2.10"}}}).start()
    t.wait(lambda: len(entries_of(h.n)) > 10, 3, "the names")
    judge_entries(t, "bok-names -json", entries_of(h.n), want, [h.n.cert, h.visitor])
    text = h.n.ctl("bok-names").out
    # The same file with the older program.
    h.n.stop()
    h.store([c for c in h.known])
    h.n.binary, present = f"{t.release_110}/bin/bok", h.n.binary
    h.start()
    t.wait(lambda: len(entries_of(h.n)) > 10, 3, "the names with 1.1.0")
    old = h.n.ctl("bok-names").out
    t.check(len(old.splitlines()) > 12, "precondition: 1.1.0 shows all of them")
    t.equal(text.splitlines(), old.splitlines(), "the text form")
    h.n.stop()
    h.n.binary = present


@test(secs=8, library=True)
def full_lists(t):
    """Lists of 128 KiB whose certificates are full of groups of "<", the character that needs most room in JSON: complete, below 1 MiB for one"""
    host, node = Host(t), os.urandom(32)
    hosts = ["10.20.30.10", "10.20.30.11"]
    config = json.dumps({**base_config(), "static_host_map": {a: ["192.0.2.10:23817"] for a in hosts}, "lighthouse": {"hosts": hosts}})
    pki = json.dumps({"ca": CA.cert.pem, "cert": make(["phones"], node=node).pem})

    def full(first):
        """About 32 certificates of just 4096 bytes, each with as many groups of 64 characters as fit."""
        out = []
        for i in range(first, first + 40):
            c = make(["<" * 64] * 58 + ["<"] * 30, [f"10.20.30.{i}/24"], f"h{i:03}.bok")
            if len(pack_list([*out, c])) > MAX_LIST:
                return out
            out.append(c)
        return out
    a, b = full(20), full(120)
    t.need(all(3900 < len(c.raw) <= 4096 for c in a + b) and MAX_LIST - 4096 < len(pack_list(a)), f"precondition: full lists, {len(a)} certificates of {len(a[0].raw)} bytes")
    for what, lists, limit in (("one list", [a], 1 << 20), ("two lists", [a, b], None)):
        text = host.call("bok_names", config, pki, stored_text([(h, pack_list(x)) for h, x in zip(hosts, lists)]))
        r = json.loads(text)
        t.need("error" not in r, f"{what}: accepted: {text[:200]}")
        part = len(text) - len(json.dumps({**r, "hosts": []}, separators=(",", ":")))
        t.note(**{what.replace(" ", "_"): f"{part >> 10} KiB"})
        t.check(limit is None or part < limit, f"{what}: hosts has {part} bytes")
        got = {e["certificate"]: (e.get("groups"), e.get("groups_cut")) for e in r["hosts"]}
        t.equal(len(got), sum(map(len, lists)), f"{what}: number of entries")
        t.check(all(got[c.name] == (c.groups, False) for x in lists for c in x), f"{what}: all groups are complete")


# --- secrets, terminals, firewall ---

HOSTILE = ["\x1b[31mred", "a\nb", "\u202eevil", "\u009b2J", "x\ry"]


@test(secs=4, library=True)
def hostile(t):
    """Groups with keys, escape sequences and texts from right to left: none of them appears unchanged in a result, a log or on a terminal"""
    host, node, network = Host(t), os.urandom(32), t.add_key(wire.Key())
    private = pem_key(t, os.urandom(32))
    groups = [*HOSTILE, network.text, private, network.text[5:]]
    # The search after the test looks for both keys in every output.
    mine, other = make(groups, node=node), make(groups, ["10.20.30.20/24"], "other.bok")
    pki = {"ca": CA.cert.pem, "cert": mine.pem, "key": pem_key(t, node)}
    texts = {"bok_check": host.call("bok_check", json.dumps(base_config()), t.add_key(wire.Key()).text, json.dumps(pki)),
             "bok_names": host.call("bok_names", json.dumps(base_config()), json.dumps({k: pki[k] for k in ("ca", "cert")}), stored_text([("10.20.30.10", pack_list([other]))]))}
    for what, text in texts.items():
        r = json.loads(text)
        got = r["certificate"] if what == "bok_check" else r["hosts"][0]
        t.equal(got.get("groups", "missing"), [f"{MARK}[31mred", f"a{MARK}b", f"{MARK}evil", f"{MARK}2J", f"x{MARK}y", "bok1:(hidden)", f"(private key hidden){MARK}", "(hidden)"], f"{what}: groups")
        for g in HOSTILE:
            t.check(g not in json.dumps(r, ensure_ascii=False) and json.dumps(g)[1:-1] not in text and g not in text, f"{what}: {g!r} does not appear")
    # The certificates of other phones in the warnings of bok invite and bok enroll.
    office = Station(t)
    office.phone("other", 40, HOSTILE)
    office.phone("another", 41, [network.text, private])
    w, r = office.both(t, "hostile groups")
    for what, text in (("bok invite", w.text), ("bok enroll", r.err)):
        t.check(warned(text), f"{what}: precondition: the warning shows groups of others")
        t.check(not any(g in text for g in HOSTILE) and "\u202e" not in text and "\u009b" not in text, f"{what}: no hostile text")
    t.equal(controls(r.err.encode()), [], "bok enroll: control characters")


@test(secs=16)
def firewall(t):
    """Firewall rules use the group in the certificate, not the one that is shown: two groups that look the same afterwards are different"""
    real, similar = "x\u202ey", f"x{MARK}y"
    long, cut = "g" * 70, "g" * 64
    lab = Lab(t, "LABC")
    for what, exact, wrong in (("a hidden character", real, similar), ("a long name", long, cut)):
        for n, groups in ((lab.L, ["servers"]), (lab.A, [exact]), (lab.B, ["servers"]), (lab.C, [wrong])):
            node = os.urandom(32)
            c = make(groups, [f"{n.vpn}/24"], f"node-{n.name}", node=node)
            n.config["pki"] = program_config(t, c, node, f"net-{n.name}")["pki"]
        lab.B.config["firewall"]["inbound"] = [{"port": "any", "proto": "any", "group": exact}]
        lab.start()
        t.check(lab.connected(lab.A, lab.B), f"{what}: the node with exactly this group gets through")
        t.need(lab.connected(lab.C, lab.L), f"{what}: precondition: the other node works")
        t.check(not lab.connected(lab.C, lab.B, 4), f"{what}: the node whose group is only shown in the same way does not")
        for n in lab.nodes.values():
            n.stop()


# --- a phone without groups, section 16.3 ---

HINT, HINT_CERT = "Use -groups to set them.", "Sign a new certificate with -groups to set them."


def missing(shown, more=0, cert=False):
    """The text of the warning. shown are the groups in quotes."""
    return f"no groups, although certificates in phones have some: {', '.join(shown)}{f' and {more} more' if more else ''}. Firewall rules for groups do not let this phone in. {HINT_CERT if cert else HINT}"


def warned(text):
    """The warnings about missing groups, without spaces."""
    return re.findall(r"Warning:(nogroups,although.*?tosetthem\.)", unwrapped(text))


class Station(Office):
    """The directory of an administrator for both commands. The CA is older than a year."""
    count = 0

    def __init__(self, t):
        Station.count += 1
        super().__init__(t, f"station{Station.count}", nodes=False)
        self.device = Device("tablet")

    def phone(self, name, number, groups, days=(-10, 200), ca=None, **options):
        """A certificate in the directory phones."""
        start, end = (int(time.time() + d * DAY) for d in days)
        return self.sign(name, number, True, ca=ca, groups=groups, start=start, end=end, **options)

    def enroll(self, *args, networks="10.20.30.30/24", name="tablet", out="x.reply"):
        q = self.device.request
        self.write("request.txt", q.text)
        base = ["enroll", "-template", "phone.yml", "-out", out, "-check", q.code, *(["-networks", networks, "-name", name] if networks else []), *args, "request.txt"]
        return self.t.run(self.t.bok, *base, cwd=self.dir, input=b"", start_new_session=True)

    def both(self, t, what, *args, name="tablet", networks="10.20.30.30/24"):
        """Runs bok invite up to the question, and bok enroll. A copy each, because the second one writes files."""
        w, = table(t, self.copy(f"{self.dir}-{what.replace(' ', '-')}"), [(what, None, [name, "-networks", networks, *args], {"size": (160, 60)})])
        r = self.enroll(*args, networks=networks, name=name)
        for f in ("x.reply", "x.reply.crt"):
            if self.exists(f):
                os.unlink(f"{self.dir}/{f}")
        t.check(w.asked, f"bok invite, {what}: the question appears: {w.err[-300:]!r}")
        t.equal(r.returncode, 0, f"bok enroll, {what}: {r.err[-300:]!r}")
        return w, r


@test(secs=14, cost=3, namespace=False)
def without_groups(t):
    """The warning about a phone without groups: every condition of section 16.3 alone, for bok invite and bok enroll"""
    other = Authority("other-net", start=int(time.time()) - 400 * DAY)

    def blocked(o):
        c = o.phone("other", 40, ["phones"])
        o.write("phone.yml", json.dumps({**base_config(), "pki": {"blocklist": [c.fingerprint.hex()]}}))

    def two_cas(o):
        o.write("ca.crt", o.ca.cert.pem + other.cert.pem)
        o.phone("other", 40, ["phones"], ca=other)
    cases = [("two phones with groups", lambda o: (o.phone("a", 40, ["phones", "family"]), o.phone("b", 41, ["phones"])), (), missing(['"family"', '"phones"'])),
             ("the new one has groups", lambda o: o.phone("a", 40, ["phones"]), ("-groups", "guests"), None), ("no directory", lambda o: None, (), None), ("others without groups", lambda o: o.phone("a", 40, []), (), None),
             ("one of two without groups", lambda o: (o.phone("a", 40, []), o.phone("b", 41, ["phones"])), (), missing(['"phones"'])), ("expired", lambda o: o.phone("a", 40, ["phones"], (-300, -1)), (), None),
             ("not valid yet", lambda o: o.phone("a", 40, ["phones"], (1, 100)), (), None), ("blocked in the template", blocked, (), None), ("of another CA", lambda o: o.phone("a", 40, ["phones"], ca=other), (), None),
             ("of a second CA that phones know", two_cas, (), missing(['"phones"'])), ("only a node in the directory", lambda o: o.sign("server", 40, groups=["servers"]), (), None),
             ("expired and valid", lambda o: (o.phone("a", 40, ["old"], (-300, -1)), o.phone("b", 41, ["new"])), (), missing(['"new"'])),
             ("five groups", lambda o: o.phone("a", 40, list("edcba")), (), missing([f'"{x}"' for x in "abcde"])), ("six groups", lambda o: (o.phone("a", 40, list("fed")), o.phone("b", 41, list("cbad"))), (), missing([f'"{x}"' for x in "abcde"], 1)),
             ("eight groups", lambda o: o.phone("a", 40, list("hgfedcba")), (), missing([f'"{x}"' for x in "abcde"], 3)),
             ("order by bytes, letters outside ASCII", lambda o: o.phone("a", 40, ["\u00e4", "z", "Z", "a", "\U0001F600"]), (), missing(['"Z"', '"a"', '"z"', '"\\u00e4"', '"\\U0001f600"'])),
             ("quotes", lambda o: o.phone("a", 40, ['a"b\\']), (), missing(['"a\\"b\\\\"'])), ("texts that are shown in the same way", lambda o: o.phone("a", 40, ["a\nb", "a\tb", "a\u200bb"]), (), missing(['"a\\ufffdb"'])),
             ("a long one", lambda o: o.phone("a", 40, ["y" * 70, "y" * 80]), (), missing([f'"{"y" * 64}"'])), ("a renewal with an empty -groups", lambda o: o.phone("tablet", 30, ["phones"]), ("-groups", ""), missing(['"phones"'])),
             ("a renewal without groups before", lambda o: o.phone("tablet", 30, []), (), None)]
    for what, change, args, want in cases:
        o = Station(t)
        change(o)
        w, r = o.both(t, what, *args)
        for command, text in (("bok invite", w.plain.split("Type yes")[0]), ("bok enroll", r.err)):
            t.equal(warned(text), [unwrapped(want)] if want else [], f"{command}, {what}")
        lines = [x for x in w.plain.splitlines() if x.startswith("Groups:")]
        t.check(len(lines) == 1 and ("none" in lines[0]) == ("guests" not in args), f"{what}: the line Groups stays: {lines}")
        t.check(re.search(r"(?m)^Groups: +(none|\"guests\")$", r.err), f"bok enroll, {what}: the line Groups stays")


@test(secs=4, namespace=False)
def existing(t):
    """bok enroll -cert with a certificate without groups: the last sentence is another one"""
    o = Station(t)
    o.phone("a", 40, ["phones"])
    q = o.device.request
    for what, groups, want in (("without groups", [], missing(['"phones"'], cert=True)), ("with groups", ["guests"], None)):
        c = o.ca.issue("tablet", q.node, networks=["10.20.30.30/24"], groups=groups)
        o.write("existing.crt", c.pem)
        r = o.enroll("-cert", "existing.crt", networks=None, out=f"{len(groups)}.reply")
        t.equal(r.returncode, 0, f"{what}: {r.err[-300:]!r}")
        t.equal(warned(r.err), [unwrapped(want)] if want else [], f"-cert {what}")
    # A file that cannot be used: an error in bok invite, a warning in bok enroll, as before. The others still count.
    o.write("phones/x.crt", "hello\n")
    r = o.enroll()
    t.equal((r.returncode, warned(r.err)), (0, [unwrapped(missing(['"phones"']))]), "bok enroll with a damaged file in phones")
    t.check("x.crt" in r.err, "and it names this file")
    w, = table(t, o, [("damaged", None, ["tablet", "-networks", "10.20.30.30/24"], {})])
    t.check(w.code == 1 and not w.asked and "x.crt" in w.err, f"bok invite refuses it: {w.err!r}")


# --- order of all warnings, and unchanged output ---

@test(secs=4, namespace=True)
def order(t):
    """As many warnings as possible at once, in the order of section 16.3, for bok invite and bok enroll"""
    from lab import sh
    sh("mount -t tmpfs tmpfs /var/lib && mkdir /var/lib/bok")
    marks = {"sshd is ignored": "12.7", "listen.port 4242": "5.7 port", "static_host_map contains host names": "5.7 names", "is large (groups: 0": "16.5 size", "bok_names.zone: names in lab": "15.13 zone", "bok_names.hosts: printer.lab": "15.13 hosts",
             "x.crt": "file in phones", "names could not be compared": "15.13 file", "would be reached as": "15.13 equal", "takes the address": "15.13 address", "no groups, although": "16.3", "unsafe networks": "14.3 unsafe",
             "only have private addresses": "14.3 private"}
    many = ["10.20.30.30/24", *(f"2001:db8:{i}::30/64" for i in range(59))]
    for readable in (True, False):
        o = Station(t)
        config = {**base_config(), "sshd": {"enabled": True}, "listen": {"host": "0.0.0.0", "port": 4242}, "bok_names": {"zone": "lab", "hosts": {"printer": "192.0.2.10"}},
                  "static_host_map": {"10.20.30.10": ["192.168.0.10:23817"], "10.20.30.11": ["vpn.example.com:23817"]}}  # .11 is no lighthouse
        o.write("phone.yml", json.dumps(config))
        o.phone("other", 40, ["phones"])
        o.phone("tablet", 30, [], unsafe=["192.0.2.0/24"])
        o.sign("TABLET.lab", 50)  # the same name on another host
        with open("/var/lib/bok/names", "wb") as f:
            f.write(names.FILE_HEAD + pack_list([o.ca.issue("guest", os.urandom(32), networks=["10.20.30.30/24"])]) if readable else b"damaged")
        w, _ = o.both(t, f"all {readable}", networks=",".join(many))
        o.write("phones/x.crt", "hello\n")
        r = o.enroll(networks=",".join(many))
        for command, text in (("bok invite", w.plain.split("Type yes")[0]), ("bok enroll", r.err)):
            text = unwrapped(text)
            blocks = ["Warning:" + x for x in text.split("Warning:")[1:]]
            got = [next((name for mark, name in marks.items() if unwrapped(mark) in x), x[:80]) for x in blocks]
            want = ["12.7", "5.7 port", "5.7 names", "16.5 size", "15.13 zone", "15.13 hosts"] + (["file in phones"] if command == "bok enroll" else []) + (["15.13 equal", "15.13 address"] if readable else ["15.13 file", "15.13 equal"]) + ["16.3"]
            want += ["14.3 unsafe", "14.3 private"] if command == "bok invite" else []
            t.equal(got, want, f"{command}, {'readable' if readable else 'unreadable'} names: order of the warnings")


def neutral(text):
    """An output without times, fingerprints, codes, keys and versions."""
    for pattern, sign in ((r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?(Z| UTC|\.\d+\S*)?", "TIME"), (r"[0-9a-f]{64}", "FINGERPRINT"), (r"\b[0-9A-Z]{4}(-[0-9A-Z]{4}){3}\b", "CODE"), (r"bok(rep|inv)1:\S+", "TEXT"), (r"\d+ characters", "LENGTH"),
                          # Another advice since 1.3.0.
                          (r"If somebody else could have seen the codes, [^.]*\.", "ADVICE")):
        text = re.sub(pattern, sign, text)
    return text


@test(secs=8, cost=2, namespace=False, previous=True)
def unchanged(t):
    """Without groups and with small certificates, bok invite, bok enroll, bok-cert sign and bok -test print what 1.1.0 prints, and write the same files"""
    if not t.release_110:
        t.skip("there is no tag v1.1.0 to build that version from")
    old, node = f"{t.release_110}/bin", os.urandom(32)
    o = Station(t)
    o.phone("other", 40, [])
    o.sign("server", 41)
    results = {}
    for version, binary in (("present", t.bok), ("1.1.0", f"{old}/bok")):
        got = results[version] = {}
        for what, args in (("new phone", ["tablet", "-file", "x.invite"]), ("groups", ["tablet", "-groups", "phones,family", "-file", "x.invite"]), ("renewal", ["other", "-file", "x.invite"])):
            c = o.copy(f"{o.dir}-{version}-{what.replace(' ', '-')}")
            w = c.window(*args, size=(160, 60), command=[binary, "invite"]).yes()
            code = w.end()
            got[f"invite, {what}"] = code, neutral(w.plain), neutral(w.out), neutral(w.err), len(c.phones()), sorted(x for x in c.files() if not x.startswith("phones"))
        for what, args in (("without groups", []), ("groups", ["-groups", "phones"]), ("QR code is too large", ["-qr"])):
            c = o.copy(f"{o.dir}-{version}-enroll-{what.replace(' ', '-')}")
            c.write("request.txt", c.device.request.text)
            r = t.run(binary, "enroll", "-template", "phone.yml", "-out", "x.reply", "-check", c.device.request.code, "-name", "tablet", "-networks", "10.20.30.30/24", *args, "request.txt", cwd=c.dir, input=b"", start_new_session=True)
            got[f"enroll, {what}"] = r.returncode, neutral(r.err), re.sub("\x1b.*", "QR", neutral(r.out)), sorted(c.files())
        s = Signer(t, name=f"signer-{version}")
        for what, options in (("no groups", {}), ("60 groups", {"groups": SIXTY}), ("version 1", {"version": 1, "groups": ["phones"]}), ("a network that is none", {"networks": ["nonsense"]})):
            r = s.sign("node-a", binary=f"{old}/bok-cert" if version == "1.1.0" else t.bok_cert, **options)
            got[f"sign, {what}"] = r.returncode, r.out, r.err.replace(f"{old}/bok-cert", "PATH").replace(t.bok_cert, "PATH"), r.new, r.cert and size.size(r.cert)
    for what, c in (("no groups", make(node=node)), ("some", make(["phones"], node=node)), ("60 groups", make(SIXTY, node=node))):
        config = program_config(t, c, node)
        for version, binary in (("present", t.bok), ("1.1.0", f"{old}/bok")):
            results[version][f"-test, {what}"] = comparable(tested(t, config, binary))
    for what, want in results["1.1.0"].items():
        t.check(want[0] in (0, 1) and (want[0] == 0 or "none" in what), f"{what}: precondition: exit code of 1.1.0: {want[0]}")
        for a, b in zip(results["present"][what], want):
            t.equal(a, b, what)

