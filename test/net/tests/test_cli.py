"""The command line, the control client, status output, start and end of the program."""
import json
import os
import re
import signal
import socket
import struct
import time

import wire
from harness import test
from lab import PORT, Lab, sh
from test_config import KEYED, Checker

VERSION = r"\S+ \(nebula 1\.\d+\.\d+\S*\)"


@test(secs=3, namespace=False)
def arguments(t):
    """Every row of DESIGN 5.1: output, stream and exit code"""
    for flag in ("-help", "-h", "--help"):
        r = t.run(t.bok, flag)
        t.equal((r.returncode, r.err), (0, ""), f"{flag}: exit code and stderr")
        for word in ("-config", "-test", "-version", "keygen", "ctl"):
            t.check(word in r.out, f"{flag}: the usage mentions {word}")
    r = t.run(t.bok, "-version")
    t.equal((r.returncode, r.err), (0, ""), "-version: exit code and stderr")
    t.check(re.fullmatch(f"bok {VERSION}\n", r.out), f"-version: {r.out!r}")
    path = t.path("missing.yml")
    for args in (["-nonsense"], ["nonsense"], ["-test", "nonsense"], ["-config", path, "nonsense"], ["-config"], ["-test=maybe"],
                 ["start"], ["keygen", "x"], ["keygen", "-x"], ["-test", "keygen"], [""]):
        r = t.run(t.bok, *args)
        t.equal(r.returncode, 1, f"{args}: exit code")
        t.check(r.err.startswith("bok: ") and r.err.count("\n") >= 1, f"{args}: message on stderr: {r.err[:200]!r}")
        t.check("panic" not in r.err, f"{args}: no crash")
    # The order of the flags, and a superfluous argument comes before -test.
    t.check("Usage" in t.run(t.bok, "-version", "-help").out or "-config" in t.run(t.bok, "-version", "-help").out, "-help wins")
    r = t.run(t.bok, "-test", "-config", path, "-version")
    t.check(r.returncode == 0 and re.fullmatch(f"bok {VERSION}\n", r.out), "-version comes before -test")
    r = t.run(t.bok, "-config", path)
    t.equal(r.returncode, 1, "missing configuration: exit code")
    t.check(r.err.startswith("bok: ") and "missing.yml" in r.err, f"missing configuration: {r.err!r}")


@test(secs=2, namespace=False)
def keygen(t):
    """keygen prints one valid key line, a new one each time, and reports a full disk"""
    seen = set()
    for _ in range(50):
        r = t.run(t.bok, "keygen")
        t.equal((r.returncode, r.err), (0, ""), "exit code and stderr")
        secret = wire.parse_key(r.out.removesuffix("\n"))
        if not t.check(secret and r.out.endswith("\n"), "exactly one key line"):
            break
        seen.add(secret)
    t.equal(len(seen), 50, "different keys")
    t.check(all(len({s[i] for s in seen}) > 25 for i in range(32)), "every byte of the keys varies")
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as f:
            import subprocess
            r = subprocess.run([t.bok, "keygen"], stdout=f, stderr=subprocess.PIPE)
        t.equal(r.returncode, 1, "exit code if the output cannot be written")
        t.check(r.stderr.startswith(b"bok: "), f"message: {r.stderr!r}")
    c = Checker(t)
    t.write("keys", t.run(t.bok, "keygen").stdout + t.run(t.bok, "keygen").stdout, 0o640)
    c.section(KEYED)
    c.valid("two generated keys as key file")
    t.outputs.clear()  # keygen is the one command whose output is a secret


@test(secs=1, namespace=False)
def static_binary(t):
    """Both programs are statically linked"""
    for path in (t.bok, t.bok_cert):
        with open(path, "rb") as f:
            head = f.read(4096)
        t.need(head[:5] == b"\x7fELF\x02", f"{path} is a 64-bit ELF program")
        at, size, count = struct.unpack_from("<Q", head, 32)[0], *struct.unpack_from("<HH", head, 54)
        kinds = {struct.unpack_from("<I", head, at + i * size)[0] for i in range(count)}
        t.check(3 not in kinds, f"{os.path.basename(path)} needs no dynamic linker")


@test(secs=6)
def control_client(t):
    """bok ctl: flags on both sides, help, errors, exit codes and streams"""
    lab = Lab(t, "L").start()
    n, bok = lab.L, t.bok
    for args in (["ctl", "-socket", n.socket, "version"], ["ctl", "version", "-socket", n.socket],
                 ["ctl", "-config", n.config_path, "version"], ["ctl", "version", "-config", n.config_path],
                 ["-config", n.config_path, "ctl", "version"], ["ctl", "-config", "/nonexistent", "-socket", n.socket, "version"]):
        r = t.run(bok, *args)
        t.check(r.returncode == 0 and r.err == "" and re.search(VERSION, r.out), f"{args}: {r.returncode} {r.out!r} {r.err!r}")
    for args in (["ctl", "-h"], ["ctl", "-help"]):
        r = t.run(bok, *args)
        t.check(r.returncode == 0 and "-socket" in r.out + r.err and "bok ctl" in r.out + r.err, f"{args} prints the usage")
        t.check("nebula ctl" not in r.out + r.err, f"{args} names the right program")
    for args in ([], ["help"]):
        r = t.run(bok, "ctl", "-socket", n.socket, *args)
        t.check(r.returncode == 0 and "bok-status" in r.out and "list-hostmap" in r.out, f"ctl {args} lists the commands")
    r = n.ctl("nonsense")
    t.check(r.returncode == 1 and "nonsense" in r.err and r.out == "", f"unknown command: {r.returncode} {r.err!r}")
    r = n.ctl("version", "-nonsense")
    t.check(r.returncode == 1 and r.err, f"unknown flag of a command: {r.err!r}")
    t.write("off.yml", json.dumps({"local_api": {"control": {"enabled": False, "socket": n.socket}}}))
    for what, args in (("no node behind the socket", ["-socket", "/run/none.sock", "version"]),
                       ("configuration that does not exist", ["-config", "/nonexistent.yml", "version"]),
                       ("control socket disabled in the configuration", ["-config", t.path("off.yml"), "version"]),
                       ("unknown flag", ["-nonsense"])):
        r = t.run(bok, "ctl", *args)
        t.check(r.returncode == 1 and r.err.strip() and r.out == "", f"{what}: {r.returncode} {r.err!r} {r.out!r}")
    r = t.run(bok, "ctl", "-socket", "/run/none.sock", "version")
    t.check(r.err.startswith("bok: "), f"prefix of the message: {r.err!r}")


@test(secs=8)
def status(t):
    """bok-status as text and JSON has the documented content"""
    lab = Lab(t, "LA")
    second = wire.Key()
    lab.L.keys = lab.A.keys = [lab.key, second]
    lab.L.config["bok"]["public_addrs"] = [lab.L.addr, "192.31.196.10:4000", "[2001:db8::10]:5", "::ffff:192.31.196.11"]
    lab.start()
    t.need(lab.connected(lab.A, lab.L), "the nodes reach each other")
    r = lab.L.ctl("bok-status", "-json")
    s = json.loads(r.out)
    t.equal(sorted(s), ["counters", "keys", "public_addrs", "version"], "fields")
    t.check(re.fullmatch(VERSION, s["version"]), f"version {s['version']!r}")
    t.equal(sorted(s["counters"]), sorted("bok." + n for n in (
        "tx.masked tx.sealed tx.decoys rx.unmasked rx.opened rx.decoys drop.foreign drop.time drop.destination "
        "drop.replayed recv_error.held nonces").split()), "counters")
    t.equal([sorted(k) for k in s["keys"]], [["fingerprint", "received", "sending"]] * 2, "fields of a key")
    addrs = [(f"{lab.L.addr}:{PORT}", False), ("192.31.196.10:4000", True), ("[2001:db8::10]:5", False), (f"192.31.196.11:{PORT}", True)]
    t.equal([(a["addr"], a["routable"]) for a in s["public_addrs"]], addrs, "public addresses")
    c = s["counters"]
    t.check(c["bok.rx.opened"] and c["bok.tx.sealed"] and c["bok.tx.masked"] and c["bok.rx.unmasked"], "counters count")
    t.equal(sum(k["received"] for k in s["keys"]), sum(c["bok.rx." + x] for x in ("unmasked", "opened", "decoys")),
            "sum of the packets per key")
    lab.A.stop()
    time.sleep(0.3)
    s = lab.L.status()
    text = lab.L.ctl("bok-status", "some", "operands")
    want = [f"version: {s['version']}"]
    want += [f"key: {k['fingerprint']} {'sending' if k['sending'] else 'receiving'}, received {k['received']}" for k in s["keys"]]
    want += [f"public_addr: {a}, {'' if r else 'not '}globally routable" for a, r in addrs]
    want += [f"{k}: {v}" for k, v in sorted(s["counters"].items())]
    t.equal((text.returncode, text.out.splitlines()), (0, want), "text output, operands are ignored")
    lab.A.start(wait=False)
    lab.A.ready()
    r = lab.A.ctl("bok-status", "-json")
    t.equal(json.loads(r.out)["public_addrs"], [], "an empty list is no null")
    t.check("public_addr: none" in lab.A.ctl("bok-status").out.splitlines(), "public_addr: none")


@test(secs=16)
def default_socket(t):
    """The default control socket for every way to leave it out, at start and after a reload"""
    lab = Lab(t, "L")
    n, default = lab.L, "/run/bok/ctl.sock"
    os.mkdir("/run/bok", 0o750)
    for name, api in (("missing", None), ("local_api null", {"local_api": None}), ("local_api a text", {"local_api": "x"}),
                      ("control null", {"local_api": {"control": None}}), ("control a list", {"local_api": {"control": [1]}}),
                      ("socket null", {"local_api": {"control": {"socket": None}}}),
                      ("socket empty", {"local_api": {"control": {"socket": ""}}})):
        n.config.pop("local_api", None)
        n.config.update(api or {})
        n.socket = default
        n.start()
        t.check(os.path.exists(default), f"{name}: socket at the default path")
        t.equal(t.run(t.bok, "ctl", "-config", n.config_path, "version").returncode, 0, f"{name}: ctl finds it by the configuration")
        since = len(n.log())
        r = n.ctl("reload")
        t.check(r.returncode == 0 and n.ctl("version").returncode == 0, f"{name}: still there after a reload")
        t.check("nebula" not in " ".join(n.grep("sock", since)), f"{name}: no path of Nebula in the log")
        t.equal(n.stop(), 0, f"{name}: exit code")
    # From an explicit path to the default one and back.
    n.config["local_api"], n.socket = {"control": {"socket": "/run/other.sock"}}, "/run/other.sock"
    n.start()
    del n.config["local_api"]
    n.reload()
    n.socket = default
    t.check(t.wait(lambda: n.ctl("version").returncode == 0, 3, "the default socket after a reload"), "moved to the default path")
    t.check(not os.path.exists("/run/other.sock"), "the old socket is gone")
    n.config["local_api"] = {"control": {"enabled": False}}
    n.reload()
    t.wait(lambda: not os.path.exists(default), 3, "disabled by a reload")
    t.check(not os.path.exists("/run/nebula") and not os.path.exists("/var/run/nebula"), "nothing at Nebula's path")


@test(secs=6)
def default_paths(t):
    """Without -config, /etc/bok/config.yml and /run/bok/ctl.sock are used"""
    lab = Lab(t, "L")
    n = lab.L
    sh("mount -t tmpfs -o mode=755 tmpfs /etc && mkdir /etc/bok && mkdir -m 750 /run/bok")
    r = t.run(t.bok, "-test")
    t.check(r.returncode == 1 and "/etc/bok" in r.err and r.err.startswith("bok: "), f"no configuration: {r.err!r}")
    del n.config["local_api"]
    n.write()
    os.symlink(n.config_path, "/etc/bok/config.yml")
    t.equal(t.run(t.bok, "-test").returncode, 0, "-test with the default configuration")
    import subprocess
    with open(n.log_path, "ab") as log:
        p = subprocess.Popen(["ip", "netns", "exec", "L", t.bok], stdout=log, stderr=log)
    t.check(t.wait(lambda: t.run(t.bok, "ctl", "version").returncode == 0, 8, "bok ctl without flags reaches the node"), "default socket")
    os.unlink("/etc/bok/config.yml")
    t.equal(t.run(t.bok, "ctl", "version").returncode, 0, "bok ctl without a readable default configuration")
    p.terminate()
    t.equal(p.wait(10), 0, "exit code")


@test(secs=8)
def exit_codes(t):
    """Errors at the start: exit code 1 and a log line. A fatal error while running: 2"""
    lab = Lab(t, "LA")
    n, a = lab.L, lab.A

    def ends(what, code, pattern):
        n.start(wait=False)
        try:
            got = n.proc.wait(10)
        except Exception:
            got = "none, it still runs"
            n.kill()
        t.equal(got, code, f"{what}: exit code")
        t.check(re.search(pattern, n.log()), f"{what}: the log explains it")
    lab.inside("L", lambda: lab.sink(PORT))
    ends("port in use", 1, "level=ERROR.*(in use|udp)")
    lab.sinks.pop().close()
    good = n.config["pki"]["cert"]
    n.config["pki"]["cert"] = a.config["pki"]["cert"]
    ends("certificate and key do not match", 1, "level=ERROR")
    n.config["pki"]["cert"] = good
    n.start()
    lab.ip("L", ["link del vpn0"])
    try:
        code = n.proc.wait(8)
    except Exception:
        code = "none, it still runs"
        n.kill()
    t.equal(code, 2, "exit code after the tun device disappeared")
    t.check(n.grep("level=ERROR"), "log line of the fatal error")


@test(secs=6)
def systemd(t):
    """READY=1 is sent once the node can be reached, and a broken NOTIFY_SOCKET is harmless"""
    lab = Lab(t, "L")
    n = lab.L
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind("/run/notify")
    s.settimeout(10)
    n.start(wait=False, prefix=["env", "NOTIFY_SOCKET=/run/notify"])
    t.equal(s.recv(100).rstrip(b"\n"), b"READY=1", "message")
    t.equal(n.ctl("version").returncode, 0, "the control socket answers at that moment")
    t.equal(n.stop(), 0, "exit code")
    s.settimeout(0.2)
    try:
        more = s.recv(100)
    except TimeoutError:
        more = None
    t.equal(more, None, "further messages")
    n.start(prefix=["env", "NOTIFY_SOCKET=/run/nothing-here"])
    t.check(n.grep("level=ERROR"), "a failure is logged as an error")
    t.equal(n.stop(), 0, "the node ran anyway")


@test(secs=8)
def capabilities(t):
    """CAP_NET_ADMIN is enough. Without a tun device, no capability is needed"""
    lab = Lab(t, "LA")
    drop = ["setpriv", "--inh-caps=-all"]
    lab.L.start(prefix=[*drop, "--bounding-set=-all,+net_admin"])
    lab.A.config["tun"] = {"disabled": True}
    lab.A.start(prefix=[*drop, "--bounding-set=-all"])
    for n, want in ((lab.L, 1 << 12), (lab.A, 0)):
        with open(f"/proc/{n.pid}/status") as f:
            t.equal(int(re.search(r"CapEff:\s+(\w+)", f.read())[1], 16), want, f"capabilities of {n.name}")
    t.check(t.wait(lambda: "10.99.0.10" in lab.A.ctl("list-hostmap", "-json").out, 6, "tunnel to the lighthouse"), "connected")


@test(secs=6)
def prometheus(t):
    """Nebula's statistics export the counters, without any key"""
    import urllib.request
    lab = Lab(t, "LA", capture=False).configure(
        {"stats": {"type": "prometheus", "listen": "127.0.0.1:9100", "path": "/metrics", "interval": "1s",
                   "namespace": "space", "subsystem": "sub"}}).start()
    t.need(lab.connected(lab.A, lab.L), "the nodes reach each other")
    time.sleep(1.5)
    text = lab.inside("L", lambda: urllib.request.urlopen("http://127.0.0.1:9100/metrics", timeout=5).read())
    t.outputs.append(("metrics", text))
    values = dict(re.findall(r"(?m)^space_sub_(\S+) (\S+)$", text.decode()))
    for name in ("bok_tx_masked", "bok_tx_sealed", "bok_rx_opened", "bok_drop_foreign", "bok_recv_error_held", "bok_nonces",
                 f"bok_key_{lab.key.fingerprint}_received"):
        t.check(name in values, f"{name} is exported")
    t.check(float(values.get("bok_rx_opened", 0)) > 0, "the values are current")


@test(secs=3)
def version_command(t):
    """The version command of a node shows Bok's version"""
    lab = Lab(t, "L").start()
    want = re.fullmatch(f"bok ({VERSION})\n", t.run(t.bok, "-version").out)
    t.need(want, "bok -version")
    t.check(want[1] in lab.L.ctl("version").out, f"{lab.L.ctl('version').out!r} contains {want[1]!r}")
    t.equal(lab.L.stop(signal.SIGINT), 0, "exit code after SIGINT")
    t.check(lab.L.grep("Goodbye"), "Goodbye")
