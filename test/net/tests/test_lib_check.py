"""libbok without a running node: versions, bok_check, generated keys, the header."""
import json
import os
import re
import time

import wire
from harness import test
from library import Host, authority, base_config, pki_texts, put, sign
from test_config import awkward_key, hidden, in_every_option
from values import CADENCE, ROUTINES, ROWS

NULL = type(None)


def prepare(t):
    """A host, a valid certificate, and the three arguments."""
    host = Host(t)
    pki = sign(t, "phone")
    key = t.add_key(wire.Key())
    return host, base_config(), key.text + "\n", pki


def fields(t, value, expected, what):
    """Exact names and types of the fields of an object."""
    t.equal({k: type(v) for k, v in value.items()}, expected, f"fields and types of {what}")


@test(secs=2)
def version(t):
    """bok_version: exact fields, the versions of the program, one line"""
    v = Host(t).json("bok_version")
    fields(t, v, {"bok": str, "nebula": str, "interface": int}, "bok_version")
    t.equal(v["interface"], 1, "version of the interface")
    t.check(re.fullmatch(r"1\.\d+\.\d+\S*", v["nebula"]), f"version of Nebula: {v['nebula']}")
    t.check(v["bok"] and not v["bok"].startswith("v") and "nebula" not in v["bok"], f"version of Bok: {v['bok']}")


@test(secs=3)
def check_valid(t):
    """bok_check of a valid configuration: every field, every variant"""
    host, c, keys, pki = prepare(t)

    def ok(what, config, pki=pki):
        r = host.check(json.dumps(config), keys, json.dumps(pki) if isinstance(pki, dict) else pki)
        t.need("error" not in r, f"{what} is valid: {r}")
        return r
    r = ok("the base", c)
    fields(t, r, {"certificate": dict, "networks": list, "unsafe_routes": list, "mtu": int, "dns": NULL, "warnings": list}, "bok_check")
    p = json.loads(t.run(t.bok_cert, "print", "-json", "-path", t.path("phone.crt")).out)
    details = (p[0] if isinstance(p, list) else p)["details"]
    t.equal(r["certificate"]["name"], "phone", "name")
    import datetime
    for field, key in (("not_before", "notBefore"), ("not_after", "notAfter")):
        t.check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["certificate"][field]), f"{field} in UTC: {r['certificate'][field]}")
        t.equal(datetime.datetime.fromisoformat(r["certificate"][field]), datetime.datetime.fromisoformat(details[key]), field)
    t.equal(sorted(r["certificate"]), ["name", "not_after", "not_before"], "fields of the certificate")
    t.equal((r["networks"], r["unsafe_routes"], r["mtu"], r["warnings"]), (["10.99.0.7/24"], [], 1300, []), "values without options")
    routes = [{"route": "192.0.2.0/24", "via": "10.99.0.1"}, {"route": "198.51.100.0/24", "via": "10.99.0.1", "install": False},
              {"route": "2001:db8::/32", "via": "10.99.0.1", "install": True}, {"route": "0.0.0.0/0", "via": "10.99.0.1", "mtu": 1000}]
    r = ok("unsafe routes", put(c, "tun.unsafe_routes", routes))
    t.equal(r["unsafe_routes"], [{"route": "192.0.2.0/24"}, {"route": "2001:db8::/32"}, {"route": "0.0.0.0/0"}], "routes to install")
    routes = [{"route": r, "via": "10.99.0.1"} for r in ("192.0.2.77/24", "198.51.100.255/25", "2001:db8:1:2::5/48", "203.0.113.9/32")]
    t.equal([x["route"] for x in ok("routes with host bits", put(c, "tun.unsafe_routes", routes))["unsafe_routes"]],
            ["192.0.2.0/24", "198.51.100.128/25", "2001:db8:1::/48", "203.0.113.9/32"], "bits behind the prefix are cleared")
    for mtu, want in ((576, 576), (1280, 1280), (8937, 8937), (9001, 8937)):
        t.equal(ok(f"mtu {mtu}", put(c, "tun.mtu", mtu))["mtu"], want, f"mtu {mtu}")
    dns = {"enabled": True, "nameservers": ["10.99.0.1", "2001:db8::53"], "search_domains": ["example.com"]}
    for what, change, want in (
            ("default of match_domains", {}, (["10.99.0.1", "2001:db8::53"], ["example.com"], ["example.com"])),
            ("empty match_domains", {"match_domains": []}, (["10.99.0.1", "2001:db8::53"], ["example.com"], [])),
            ("own match_domains", {"match_domains": ["example.net", "com"]}, (["10.99.0.1", "2001:db8::53"], ["example.com"], ["example.net", "com"])),
            ("not enabled", {"enabled": False}, None), ("enabled missing", {"enabled": None}, None)):
        r = ok(what, put(c, "dns", {**dns, **change}))
        t.equal(r["dns"], want and dict(zip(("servers", "search_domains", "match_domains"), want)), f"dns, {what}")
        t.equal(r["warnings"], [], f"no warning about dns, {what}")
    # The certificates may as well be in the configuration, with every way to say so.
    inline = put(c, "pki", pki)
    for name, p in (("NULL", None), ("empty text", ""), ("empty object", {}), ("null fields", {"ca": None, "cert": None, "key": None}),
                    ("only the key", {"key": pki["key"]})):
        t.equal(ok(f"PEM in the configuration, pki is {name}", inline, p)["certificate"]["name"], "phone", "name")
    other = sign(t, "tablet", number=8)
    t.equal(ok("pki replaces the options", inline, other)["networks"], ["10.99.0.8/24"], "networks of the certificate from pki")
    many = host.do("many", "bok_check", [json.dumps(c), keys, json.dumps(pki)], 10, 8)
    t.equal((len(many["results"]), many["errors"]), (1, []), "80 checks from 8 threads give one result")


@test(secs=2)
def check_versions(t):
    """Certificates of version 1, and of both versions for one key"""
    host, c, keys, _ = prepare(t)
    ca1 = authority(t, "old-authority", -3600, "8760h", "-version", "1")
    r = host.check(json.dumps(c), keys, json.dumps(sign(t, "old", ca1, 0, "-version", "1")))
    t.equal(r.get("networks"), ["10.99.0.7/24"], f"a certificate of version 1: {r}")
    # Both certificates need the same key pair, so it is made first.
    pair = host.json("bok_generate_node_keys")
    t.write("pub", pair["public_key"])
    texts = {"ca": "", "cert": "", "key": pair["private_key"]}
    for version in (1, 2):
        t.run(t.bok_cert, "sign", "-ca-crt", f"{t.pki}/ca.crt", "-ca-key", f"{t.pki}/ca.key", "-version", str(version), "-name",
              f"both-{version}", "-networks", "10.99.0.21/24", "-in-pub", t.path("pub"), "-out-crt", t.path(f"both{version}.crt"))
        with open(t.path(f"both{version}.crt")) as f:
            texts["cert"] += f.read()
    with open(f"{t.pki}/ca.crt") as f:
        texts["ca"] = f.read()
    r = host.check(json.dumps(c), keys, json.dumps(texts))
    t.equal((r.get("networks"), r.get("certificate", {}).get("name")), (["10.99.0.21/24"], "both-2"), f"version 2 is preferred: {r}")


@test(secs=4)
def check_codes(t):
    """Every code of bok_check, and which error comes first"""
    host, c, keys, pki = prepare(t)

    def bad(what, code, text, config=c, keys=keys, pki=pki):
        r = host.check(config if isinstance(config, (str, NULL)) else json.dumps(config), keys,
                       json.dumps(pki) if isinstance(pki, (dict, list)) else pki)
        fields(t, r, {"code": str, "error": str}, what)
        t.equal(r.get("code"), code, f"{what}: code, {r}")
        t.check(re.fullmatch(text, r.get("error", "")), f"{what}: expected {text!r}, got {r.get('error')!r}")
        return r
    # config
    bad("NULL as configuration", "config", "no bok section in config", None)
    bad("empty configuration", "config", "no bok section in config", "")
    bad("no section", "config", "no bok section in config", {"listen": {}})
    bad("YAML", "config", "config: yaml: .*(\n.*)*", "a: [")
    bad("not a mapping", "config", "config: yaml: .*(\n.*)*", "- a\n")
    bad("not UTF-8", "config", "config: .*(\n.*)*", "a: \udcff\udcfe\nbok: {}\n")
    bad("line and option", "config", r"config:3: bok\.junk: must be a mapping", "listen: {port: 5}\nbok:\n  junk: 5\n")
    bad("unknown option", "config", r"config:2: bok\.x: unknown option", "bok:\n  x: 5\n")
    bad("range", "config", r"config:2: bok\.max_datagram: must be between 576 and 1452", "bok:\n  max_datagram: 5\n")
    bad("address without port", "config", r"config:1: bok\.public_addrs: entry 1 has no port and listen\.port is 0",
        "bok: {public_addrs: [192.0.2.1]}\nlisten: {port: 0}\n")
    bad("a route that Nebula refuses", "config", "(?s).+", put(c, "tun.unsafe_routes", [{"route": "nonsense", "via": "10.99.0.1"}]))
    bad("a firewall rule that Nebula refuses", "config", "(?s).+", put(c, "firewall.inbound", [{"port": "x", "proto": "any", "host": "any"}]))
    bad("dns without servers", "config", "(?s).+", put(c, "dns", {"enabled": True, "nameservers": [], "search_domains": ["example.com"]}))
    # keys
    k = [t.add_key(wire.Key()).text for _ in range(5)]
    for what, text, error in (("NULL", None, "no key"), ("empty", "", "no key"), ("comments", "# a\n\n", "no key"),
                              ("garbage", f"\nhello\n{k[0]}\n", "line 2: not a bok1 key"), ("other format", "bok2:" + k[0][5:], "line 1: not a bok1 key"),
                              ("twice", f"{k[0]}\n{k[1]}\n\n{k[0]}\n", "line 4: repeats the key in line 1"),
                              ("five", "\n".join(k), "more than four keys"), ("large", "#" * 65537, "larger than 64 KiB")):
        bad(f"keys, {what}", "keys", f"keys: {error}", keys=text)
    r = host.check(json.dumps(c), f"# x\r\n  {k[0]} \r\n\t{k[1]}\n{k[2]}\n{k[3]}", json.dumps(pki))
    t.check("error" not in r, f"four keys with white space are valid: {r}")
    # ca, cert, key
    for field in ("ca", "cert", "key"):
        less = {f: v for f, v in pki.items() if f != field}
        bad(f"{field} missing", field, rf"pki\.{field}: missing", pki=less)
        bad(f"{field} empty", field, rf"pki\.{field}: missing", pki={**pki, field: ""})
        bad(f"{field} null", field, rf"pki\.{field}: missing", pki={**pki, field: None})
        for what, value in (("path", f"/etc/bok/{field}.crt"), ("pkcs11", "pkcs11:id=%01;object=x"), ("text", "hello")):
            bad(f"{field} as {what}", field, rf"pki\.{field}: must be a PEM text, not a file", pki={**pki, field: value})
            bad(f"{field} as {what} in the configuration", field, rf"pki\.{field}: must be a PEM text, not a file",
                put(c, f"pki.{field}", value), pki=less)
        bad(f"{field} with garbage", field, "(?s).+", pki={**pki, field: "-----BEGIN X-----\nAAAA\n-----END X-----\n"})
        bad(f"{field} with a cut block", field, "(?s).+", pki={**pki, field: pki[field][:len(pki[field]) // 2]})
    bad("CA in place of the certificate", "cert", "(?s).+", pki={**pki, "cert": pki["ca"]})
    bad("certificate in place of the CA", "ca", "(?s).+", pki={**pki, "ca": pki["cert"]})
    other = authority(t, "other-authority")
    bad("signed by another CA", "cert", "(?s).+", pki={**sign(t, "stranger", other), "ca": pki["ca"]})
    bad("key of another certificate", "key", "(?s).+", pki={**pki, "key": sign(t, "tablet")["key"]})
    print_cert = json.loads(t.run(t.bok_cert, "print", "-json", "-path", t.path("phone.crt")).out)
    finger = (print_cert[0] if isinstance(print_cert, list) else print_cert)["fingerprint"]
    bad("on the block list", "cert", "(?s).+", put(c, "pki.blocklist", [finger]))
    # time
    day = 86400
    bad("expired", "cert_expired", "(?s).+", pki=sign(t, "expired", None, -7200, "-duration", "1h"))
    bad("not yet valid", "cert_not_yet_valid", "(?s).+", pki=sign(t, "future", None, 2 * day, "-duration", "1h"))
    old = authority(t, "old-authority", -30 * day, "240h")
    bad("the CA has expired", "cert_expired", "(?s).+", pki=sign(t, "orphan", old, -29 * day))
    new = authority(t, "new-authority", 3 * day, "240h")
    bad("the CA is not yet valid", "cert_not_yet_valid", "(?s).+", pki=sign(t, "early", new, 4 * day))
    # internal
    wrong = r"pki: not a JSON object with the texts ca, cert and key"
    for what, value in (("no JSON", "hello"), ("list", []), ("number", "5"), ("text", '"x"'), ("unknown field", {**pki, "x": ""}),
                        ("number as field", {**pki, "ca": 5}), ("list as field", {**pki, "key": [pki["key"]]}), ("cut off", json.dumps(pki)[:-5]),
                        ("something behind it", json.dumps(pki) + "x")):
        bad(f"pki, {what}", "internal", wrong, pki=value)
    # order: pki, configuration, keys, ca, cert, key
    bad("pki before the configuration", "internal", wrong, "a: [", "x", "x")
    bad("configuration before keys", "config", "(?s).+", "a: [", "x", {})
    bad("keys before certificates", "keys", "keys: line 1: not a bok1 key", c, "x", {})
    bad("ca before cert and key", "ca", r"pki\.ca: missing", c, keys, {})
    bad("cert before key", "cert", r"pki\.cert: missing", c, keys, {"ca": pki["ca"]})
    t.check(host.alive(), "the process survived all of them")


@test(secs=3)
def check_sections(t):
    """Sections and options that the library ignores, refuses, or warns about (DESIGN 12.7, 5.7)"""
    host, c, keys, pki = prepare(t)
    pki = json.dumps(pki)

    def warnings(what, config, *expected):
        r = host.check(json.dumps(config), keys, pki)
        t.check("error" not in r, f"{what} is valid: {r}")
        t.equal(sorted(r.get("warnings", [])), sorted(expected), f"{what}: warnings")
    for name in ("sshd", "stats", "local_api"):
        text = f"{name} is ignored in the library"
        for content in ({"enabled": True}, "nonsense", 5, [1], {"type": "prometheus", "path": "bad{", "listen": 7, "interval": "x"}, {}):
            warnings(f"{name} with {content!r}", put(c, name, content), text)
        warnings(f"{name} with null", put(c, name, None))
    text = "lighthouse.serve_dns is ignored in the library"
    warnings("serve_dns", put(put(c, "lighthouse.serve_dns", True), "lighthouse.dns", {"host": "x", "port": "y"}), text)
    warnings("serve_dns false", put(c, "lighthouse.serve_dns", False))
    warnings("tun.disabled", put(c, "tun.disabled", True), "tun.disabled is ignored in the library")
    warnings("tun.disabled false", put(c, "tun.disabled", False))
    for name in ("routines", "tun.routines", "listen.routines"):
        warnings(name, put(c, name, 4), f"{name} is ignored, the library uses one routine")
        warnings(f"{name} 1", put(c, name, 1))
    text = "bok.key_file is ignored, the keys are passed separately"
    for value in ("/etc/bok/keys", "relative", 5, "", ["x"]):
        warnings(f"key_file {value!r}", put(c, "bok.key_file", value), text)
    # Those of the program.
    warnings("lighthouse", put(put(put(c, "lighthouse.am_lighthouse", True), "lighthouse.hosts", []), "listen.port", 23817),
             "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered")
    warnings("port", put(c, "listen.port", 4242), "listen.port 4242 is known as the port of Nebula, use another one")
    warnings("send_recv_error", put(c, "listen.send_recv_error", "never"),
             'listen.send_recv_error is not "always", recovery after a crash takes longer')
    warnings("accept_recv_error", put(c, "listen.accept_recv_error", "never"),
             'listen.accept_recv_error is not "always", recovery after a crash takes longer')
    warnings("names", put(c, "static_host_map", {"10.99.0.10": ["node.example.com:23817"]}),
             "static_host_map contains host names, their DNS queries are not disguised")

    def refused(what, config, text):
        r = host.check(json.dumps(config), keys, pki)
        t.equal(r, {"code": "config", "error": text}, what)
    refused("name in listen.host", put(c, "listen.host", "phone.example.com"), "listen.host: must be an address, not a name")
    for host_ok in ("0.0.0.0", "::", "[::]", "192.0.2.7", "2001:db8::7"):
        warnings(f"listen.host {host_ok}", put(c, "listen.host", host_ok))
    refused("name in advertise_addrs", put(c, "lighthouse.advertise_addrs", ["192.0.2.7:4000", "phone.example.com:4000"]),
            "lighthouse.advertise_addrs: entry 2 is not address:port")
    refused("advertise_addrs without port", put(c, "lighthouse.advertise_addrs", ["192.0.2.7"]),
            "lighthouse.advertise_addrs: entry 1 is not address:port")
    warnings("valid advertise_addrs", put(c, "lighthouse.advertise_addrs", ["192.0.2.7:4000", "[2001:db8::7]:4000", "192.0.2.7:0"]))
    for mtu in (575, 1, 0, -5):
        refused(f"mtu {mtu}", put(c, "tun.mtu", mtu), "tun.mtu: must be at least 576")


@test(secs=3)
def check_values(t):
    """Values that would end the node are refused by bok_check, the nearest sensible ones accepted"""
    host, c, keys, pki = prepare(t)
    pki = json.dumps(pki)
    for option, text, bad, good in ROWS:
        for v in bad:
            t.equal(host.check(json.dumps(put(c, option, v)), keys, pki), {"code": "config", "error": f"{option}: {text}"}, f"{option}: {v}")
        for v in good:
            r = host.check(json.dumps(put(c, option, v)), keys, pki)
            t.check("error" not in r, f"{option}: {v} is accepted: {r}")
    option, text, bad, good = CADENCE
    names = put(c, "static_host_map", {"10.99.0.10": ["node.example.com:23817"]})
    t.equal(host.check(json.dumps(put(names, option, bad[0])), keys, pki), {"code": "config", "error": f"{option}: {text}"}, option)
    t.check("error" not in host.check(json.dumps(put(names, option, good[0])), keys, pki), f"{option}: {good[0]} is accepted")
    t.check("error" not in host.check(json.dumps(put(c, option, bad[0])), keys, pki), f"{option} without names does no harm")
    # The library ignores statistics, the disabled device and the number of routines.
    for option, _, bad, _ in ROUTINES:
        t.check("error" not in host.check(json.dumps(put(c, option, bad[0])), keys, pki), f"{option} is ignored")
    for option, v in (("stats", {"type": "prometheus", "path": "bad{", "namespace": "x"}),):
        t.check("error" not in host.check(json.dumps(put(c, option, v)), keys, pki), f"{option} is ignored")


def expanding(references, length=1000):
    """A small YAML text that becomes large when its aliases are expanded."""
    return f"x: &x {'a' * length}\ny: [" + ", ".join(["*x"] * references) + "]\n"


@test(secs=4)
def size_limits(t):
    """Aliases that expand to more than 4 MiB, and too many ports in firewall rules: errors without much memory"""
    host, c, keys, pki = prepare(t)
    pki, text = json.dumps(pki), "\n".join(f"{k}: {json.dumps(v)}" for k, v in c.items()) + "\n"
    before = host.do("resources")["memory"]
    limit = {"code": "config", "error": "config: larger than 4 MiB when its aliases are expanded"}
    for references in (5000, 20000, 60000):
        t.equal(host.check(text + expanding(references), keys, pki), limit, f"{references} aliases of 1000 characters")
    nested = "".join(f"n{i}: &n{i} [" + ", ".join([f"*n{i - 1}" if i else "aaaaaaaaaa"] * 9) + "]\n" for i in range(8))
    r = host.check(text + nested, keys, pki)
    t.equal(r.get("code"), "config", f"nested aliases: {r}")
    for references in (10, 2000):
        t.check("error" not in host.check(text + expanding(references), keys, pki), f"{references} aliases are accepted")
    t.check(host.check(text + "z: " + "a" * 1_000_000 + "\n", keys, pki).get("networks"), "a long text without aliases is accepted")
    # Nebula stores each port of a range.
    def rule(port, **more):
        return {"port": port, "proto": "tcp", "host": "any", **more}
    full, half, both = "1-65535", "1-32768", {"ca_name": "example", "ca_sha": "00" * 32}
    error = {"code": "config", "error": 'firewall: the port ranges of all rules contain more than 65536 ports, use "any"'}
    for what, inbound, outbound, valid in (
            ("65535 ports", [rule(full)], [], True), ("65536 ports", [rule(full), rule("80")], [], True),
            ("65537 ports", [rule(full), rule("80"), rule("81")], [], False),
            ("65536 ports in both directions", [rule(half)], [rule(half)], True),
            ("65537 ports in both directions", [rule(half)], [rule(half), rule("any")], False),
            ("65536 ports with a CA by name and fingerprint", [rule(half, **both)], [], True),
            ("65538 ports with a CA by name and fingerprint", [rule("1-32769", **both)], [], False),
            ("the CA only by name", [rule(full, ca_name="example")], [], True),
            ("ICMP counts once", [rule(full), rule("any", proto="icmp")], [], True),
            ("any and fragment count once", [rule("1-65534"), rule("any")], [rule("fragment", proto="any")], True),
            ("one too many with fragment", [rule(full), rule("any")], [rule("fragment", proto="any")], False),
            ("many full ranges", [rule(full)] * 10, [], False), ("1000 rules with any", [rule("any")] * 1000, [], True)):
        r = host.check(json.dumps({**c, "firewall": {"inbound": inbound, "outbound": outbound}}), keys, pki)
        t.check("error" not in r if valid else r == error, f"{what}: {r}")
    after = host.do("resources")["memory"]
    t.note(memory_before=round(before), memory_after=round(after))
    t.check(after - before < 250, f"memory grew from {before:.0f} to {after:.0f} MiB")
    # The same rules hold for start and reload.
    fd = host.do("lift", host.do("open", "/dev/null", os.O_RDWR))
    t.equal(host.call("bok_start", text + expanding(20000), keys, pki, fd, -1), limit["error"], "bok_start")


@test(secs=2)
def merge_keys(t):
    """A quoted key "<<" is ordinary text and has no effect, a real merge key is followed and checked"""
    host, c, keys, pki = prepare(t)
    pki = json.dumps(pki)
    harmful = {"sshd": {"enabled": True}, "listen": {"batch": 99999, "host": "a.example.com"}, "bok": {"junk": 5}, "tun": {"mtu": 5}}
    for what, config in (("top level", {**c, "<<": harmful}), ("lighthouse", put(c, "lighthouse.<<", {"interval": -1, "serve_dns": True})),
                         ("tun", put(c, "tun.<<", {"mtu": 5, "disabled": True, "routines": 9}))):
        r = host.check(json.dumps(config), keys, pki)
        t.equal((r.get("mtu"), r.get("warnings")), (1300, []), f'quoted "<<" in {what}: {r}')
    text = "\n".join(f"{k}: {json.dumps(v)}" for k, v in c.items() if k not in ("listen", "lighthouse")) + "\n"
    merged = text + "x: &x {batch: 99999, port: 0}\nlisten: {<<: *x}\nlighthouse: {hosts: [10.99.0.10]}\n"
    t.equal(host.check(merged, keys, pki), {"code": "config", "error": "listen.batch: must not be above 1024"}, "a refused value through a merge key")
    merged = text + "x: &x {sshd: {enabled: true}, tun: {mtu: 1400}}\n<<: *x\nlighthouse: {hosts: [10.99.0.10]}\n"
    r = host.check(merged, keys, pki)
    t.equal((r.get("mtu"), r.get("warnings")), (1400, ["sshd is ignored in the library"]), f"sections through a merge key: {r}")


@test(secs=2)
def imported(t):
    """A configuration written for a computer, with paths in every place, works with the argument pki"""
    host, _, keys, pki = prepare(t)
    with open(f"{t.root}/README.md") as f:
        readme = f.read()
    config = re.search(r"(?ms)^```yaml\n(# laptop\n.*?)^```$", readme)[1]
    t.need("/etc/bok/ca.crt" in config and "key_file: /etc/bok/keys" in config, "the README has such a configuration")
    config += "sshd: {enabled: true, listen: 127.0.0.1:2222, host_key: /etc/bok/ssh_host_key}\n"
    r = host.check(config, keys, json.dumps(pki))
    t.equal(r.get("networks"), ["10.99.0.7/24"], f"valid: {r}")
    t.equal(sorted(r.get("warnings", [])), ["bok.key_file is ignored, the keys are passed separately", "sshd is ignored in the library"], "warnings")
    t.equal(host.check(config, keys, None), {"code": "ca", "error": "pki.ca: must be a PEM text, not a file"}, "without pki")


@test(secs=4)
def isolated(t):
    """bok_check gives the same result in a process that may open neither files nor sockets"""
    traced = Host(t, trace=True)
    host, c, keys, pki = prepare(t)
    full = {**c, "sshd": {"enabled": True, "host_key": "/etc/bok/x"}, "dns": {"enabled": True, "nameservers": ["10.99.0.1"], "search_domains": ["a.example"]},
            "tun": {"unsafe_routes": [{"route": "192.0.2.0/24", "via": "10.99.0.1"}]}}
    traced.delay({"refuse": ["open", "openat", "openat2", "creat", "socket", "bind", "listen", "connect"]})
    since = time.time()
    for what, a in (("simple", (json.dumps(c), keys, json.dumps(pki))), ("with everything", (json.dumps(full), keys, json.dumps(pki))),
                    ("keys", (json.dumps(c), "x", json.dumps(pki))), ("route", (json.dumps(put(c, "tun.unsafe_routes", [{"route": "x"}])), keys, json.dumps(pki)))):
        t.equal(traced.check(*a), host.check(*a), f"{what}: result without files and sockets")
    t.check(traced.json("bok_version") and traced.call("bok_generate_network_key"), "other functions without a node")
    tried = [(e["name"], e.get("path")) for e in traced.calls(since=since) if e["name"] in ("open", "openat", "openat2", "socket", "bind", "connect", "listen")]
    t.note(attempts=sorted(set(map(str, tried))))
    # Only names in static_host_map can lead to DNS queries, which section 12 of the architecture accepts.
    names = json.dumps(put(c, "static_host_map", {"10.99.0.10": ["node.example.com:23817", "192.0.2.10:23817"]}))
    t.equal(traced.check(names, keys, json.dumps(pki)), host.check(names, keys, json.dumps(pki)), "host names: result without files and sockets")
    t.equal([x for x in tried if x[0] == "socket"], [], "sockets that the library tried to open")


@test(secs=16)
def split_keys(t):
    """Keys in options that Nebula splits or changes before it quotes them: no piece is in a result"""
    host, c, keys, pki = prepare(t)
    key, count = awkward_key(t), 0
    for text in (key.text, key.text[5:]):
        for name, config in in_every_option(c, text):
            r = host.call("bok_check", json.dumps(config), keys, json.dumps(pki))
            count += '"error"' in r
            hidden(t, name, r, False, key.text[5:])
    t.check(count > 100 and host.alive(), f"precondition: many of these values are errors: {count}")


@test(secs=2)
def generate(t):
    """Generated keys are valid, always different, and usable with bok-cert"""
    host = Host(t)
    lines = [host.call("bok_generate_network_key") for _ in range(30)]
    t.check(all(wire.parse_key(x) for x in lines), "network keys, without a line break")
    t.equal(len(set(lines)), 30, "different network keys")
    pairs = [host.json("bok_generate_node_keys") for _ in range(10)]
    for p in pairs:
        fields(t, p, {"private_key": str, "public_key": str}, "bok_generate_node_keys")
        for field, label in (("private_key", "PRIVATE"), ("public_key", "PUBLIC")):
            t.check(re.fullmatch(rf"-----BEGIN NEBULA X25519 {label} KEY-----\n[A-Za-z0-9+/]{{43}}=\n-----END NEBULA X25519 {label} KEY-----\n?",
                                 p[field]), f"form of {field}")
    t.equal(len({p["private_key"] for p in pairs}), 10, "different node keys")
    t.add_pem("generated key", pairs[0]["private_key"])
    t.write("phone.pub", pairs[0]["public_key"])
    r = t.run(t.bok_cert, "sign", "-ca-crt", f"{t.pki}/ca.crt", "-ca-key", f"{t.pki}/ca.key", "-name", "phone", "-networks",
              "10.99.0.7/24", "-in-pub", t.path("phone.pub"), "-out-crt", t.path("phone.crt"))
    t.need(r.returncode == 0, f"bok-cert accepts the public key: {r.err}")
    texts = pki_texts(t, "node-alpha")
    with open(t.path("phone.crt")) as f:
        texts.update(cert=f.read(), key=pairs[0]["private_key"])
    r = host.check(json.dumps(base_config()), lines[0], json.dumps(texts))
    t.equal(r.get("networks"), ["10.99.0.7/24"], f"the whole path of a new phone: {r}")


@test(secs=6, namespace=False, library=True)
def c_program(t):
    """A C program that uses every function compiles without a warning and runs, also as C++"""
    header = os.path.join(os.path.dirname(t.libbok), "bok.h")
    with open(header) as f:
        text = f.read()
    with open(f"{t.root}/doc/DESIGN.md") as f:
        documented = re.search(r"(?ms)^### 12\.1 .*?^```c\n(.*?)^```$", f.read())[1]
    if "bok_enroll" not in text:  # these functions are added to both together with the enrolment
        documented = "\n\n".join(b for b in documented.split("\n\n") if "bok_enroll" not in b)
    t.check(text == documented, "bok.h is the text in section 12.1")
    source = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib/use_all.c")
    folder = os.path.dirname(t.libbok)
    flags = ["-Wall", "-Wextra", "-Werror", "-pedantic", "-I", folder]
    link = ["-L", folder, "-lbok", f"-Wl,-rpath,{folder}"]
    for name, command in (("C99", ["cc", "-std=c99", *flags, source]), ("C17", ["cc", "-std=c17", *flags, source]),
                          ("C++", ["c++", "-std=c++17", *flags, "-x", "c++", source, "-x", "none"])):
        r = t.run(*command, "-o", t.path("use_all"), *link, timeout=60)
        if not t.check(r.returncode == 0 and r.err == "", f"compiles as {name}: {r.err[-1500:]}"):
            continue
        r = t.run(t.path("use_all"))
        t.check(r.returncode == 0 and r.out == "ok\n", f"runs as {name}: {r.returncode} {r.out!r} {r.err!r}")
    # A wrong argument must be noticed, otherwise the flags prove nothing.
    t.write("wrong.c", '#include "bok.h"\nint main(void) { bok_start("", "", "", "tun", 1); return 0; }\n')
    t.check(t.run("cc", *flags, t.path("wrong.c"), "-o", t.path("wrong"), *link).returncode != 0, "a wrong call does not compile")
