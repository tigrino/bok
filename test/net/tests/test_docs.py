"""The instructions for users, followed literally. Commands and configurations are read from
the README, doc/examples and the service file, not copied into this test."""
import os
import re
import subprocess
import time

import wire
from harness import test
from lab import Background, Lab, gap, races, sh

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))


def read(*path):
    with open(os.path.join(ROOT, *path)) as f:
        return f.read()


def section(title):
    """The text of one section of the README, and its code blocks as pairs of language and content."""
    m = re.search(rf"(?ms)^(#+) {re.escape(title)}$(.*?)(?=^#{{2,3}} |\Z)", read("README.md"))
    return m[2], re.findall(r"(?ms)^```(\w*)\n(.*?)^```$", m[2])


class Computer:
    """A computer with its own /etc/bok and /run/bok, as after installing the package."""

    def __init__(self, t, lab, name, address, isolated=False):
        self.t, self.name, self.dir = t, name, t.path(name)
        lab.connect(name, [address], isolated)
        os.mkdir(self.dir, 0o750)
        os.makedirs("/run/bok", exist_ok=True)
        # All public addresses of the examples are neighbours in this network.
        sh(f"ip -n {name} route add default dev e0")
        # Keeps the namespace of the mounts alive.
        self.holder = subprocess.Popen(
            ["ip", "netns", "exec", name, "sh", "-c", f"mount --bind {self.dir} /etc/bok && "
             "mount -t tmpfs -o mode=750 tmpfs /run/bok && echo ready && exec sleep infinity"], stdout=subprocess.PIPE)
        t.need(self.holder.stdout.readline() == b"ready\n", f"{name} is prepared")
        self.proc = None
        unit = read("debian", "bok.service")
        self.start_command = re.search(r"(?m)^ExecStart=(.*)$", unit)[1]
        self.reload_command = re.search(r"(?m)^ExecReload=(.*)$", unit)[1]

    def shell(self, command, check=True):
        """Runs a command from the documents. sudo and systemctl are replaced by what they do."""
        command = re.sub(r"sudo (-u bok )?", "", command)
        command = command.replace("systemctl reload bok", self.reload_command).replace("/usr/bin/", "")
        r = self.t.run("nsenter", "-t", str(self.holder.pid), "-m", "-n", "sh", "-ec", command)
        if check:
            self.t.check(r.returncode == 0, f"{self.name}: {command}: code {r.returncode} {r.err[-600:]}")
        return r

    def install(self, source, files):
        for f in files:
            self.t.run("cp", f"{source}/{f}", self.dir)

    def start(self):
        with open(self.t.path(self.name + ".log"), "ab") as log:
            self.proc = subprocess.Popen(["nsenter", "-t", str(self.holder.pid), "-m", "-n",
                                          *self.start_command.replace("/usr/bin/", "").split()], stdout=log, stderr=log)
        self.t.need(self.t.wait(lambda: self.shell("bok ctl version", False).returncode == 0, 10, f"{self.name} runs"),
                    f"{self.name} started")

    def status(self):
        return self.shell("bok ctl bok-status").out

    def ping(self, address, seconds=1.2):
        out = self.shell(f"timeout -s INT {seconds} ping -D -n -i 0.2 {address} || true").out
        return [float(m) for m in re.findall(r"(?m)^\[([\d.]+)\] \d+ bytes from", out)]

    def reaches(self, address, seconds=20):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.ping(address):
                return True
        return False

    def stop(self):
        self.proc.terminate()
        self.t.equal(self.proc.wait(10), 0, f"{self.name}: exit code")
        with open(self.t.path(self.name + ".log")) as f:
            log = f.read()
        self.t.check(not re.search(r"(?m)^(panic|fatal error)", log), f"{self.name}: no crash")
        self.t.equal([p for ours, p in races(log) if ours], [], f"{self.name}: data races")
        self.t.equal(re.findall(r".*level=WARN.*subsystem=bok.*", log), [], f"{self.name}: warnings of Bok")


def workshop(t):
    """The trusted computer: bok and bok-cert in the path, and a user and group bok as after
    installation. Only one user exists in the namespace, so bok is another name for it."""
    t.write("path/.keep", "")
    os.symlink(t.bok, t.path("path/bok"))
    os.symlink(t.bok_cert, t.path("path/bok-cert"))
    os.environ["PATH"] = t.path("path") + ":" + os.environ["PATH"]
    sh("mount -t tmpfs -o mode=755 tmpfs /etc && mkdir /etc/bok /etc/netns")
    with open("/etc/passwd", "w") as f:
        f.write("root:x:0:0::/:/bin/sh\nbok:x:0:0::/:/bin/sh\n")
    with open("/etc/group", "w") as f:
        f.write("root:x:0:\nbok:x:0:\n")
    os.mkdir(t.path("trusted"))
    return t.path("trusted")


def remember(t, path):
    """Registers the generated keys, so that the logs are searched for them."""
    with open(path) as f:
        lines = f.read().split()
    keys = [wire.Key(wire.parse_key(x)) for x in lines]
    for k in keys:
        t.add_key(k)
    return lines, keys


def follow_setup(t, trusted):
    commands = section("Setting up a network")[1][0][1]
    t.need("bok-cert ca" in commands and "bok keygen" in commands, "the README shows how to create certificates and keys")
    r = t.run("sh", "-ec", commands, cwd=trusted)
    t.need(r.returncode == 0, f"the commands work: {r.err}")
    t.equal(os.stat(f"{trusted}/keys").st_mode & 0o777, 0o600, "mode of the new key file")
    t.equal(os.stat(f"{trusted}/ca.key").st_mode & 0o077, 0, "ca.key is private")
    return remember(t, f"{trusted}/keys")


@test(secs=26)
def readme(t):
    """README: create keys, configure two computers, check, start, ping, change the key in three rounds"""
    trusted = workshop(t)
    lines, keys = follow_setup(t, trusted)
    lab = Lab(t, "")
    text, blocks = section("Setting up a network")
    configs = {re.match(r"# (\w+)\n", b)[1]: b for lang, b in blocks if lang == "yaml"}
    t.equal(sorted(configs), ["laptop", "lighthouse"], "configurations in the README")
    computers = {"lighthouse": Computer(t, lab, "L", "203.0.113.10/24"), "laptop": Computer(t, lab, "A", "203.0.113.50/24")}
    check = [b for lang, b in blocks if "bok -test" in b][0].strip().splitlines()
    t.equal(check[-1], "sudo systemctl enable --now bok", "the last command starts the service")
    for name, c in computers.items():
        t.write(f"{c.name}/config.yml", configs[name], 0o644)
        c.install(trusted, ["ca.crt", f"{name}.crt", f"{name}.key", "keys"])
        for command in check[:-1]:
            c.shell(command)
        t.equal({os.stat(f"{c.dir}/{f}").st_mode & 0o777 for f in os.listdir(c.dir)}, {0o640}, "modes after the chmod of the README")
        c.start()
    lighthouse, laptop = computers.values()
    t.need(laptop.reaches("10.20.30.1") and lighthouse.reaches("10.20.30.2"), "ping in both directions")
    t.check(f"key: {keys[0].fingerprint} sending" in laptop.status(), "bok-status shows the key")

    # The three rounds, on all nodes before the next one starts.
    rounds = re.findall(r"(?m)^\d\. (.*)$", section("Changing the network key")[0])
    t.equal(rounds, ["Add the new key to `keys` as the second line.", "Move the new key to the first line.",
                     "Remove the old key."], "the rounds that this test follows")
    new = t.run("bok", "keygen").out.strip()
    t.add_key(key := wire.Key(wire.parse_key(new)))
    start = time.time()
    ping = Background(lambda: laptop.ping("10.20.30.1", 9))
    for number, content in enumerate(([lines[0], new], [new, lines[0]], [new]), 1):
        for c in computers.values():
            t.write(f"{c.name}/keys", "\n".join(content) + "\n", 0o640)
            c.shell("sudo systemctl reload bok")
        for c in computers.values():
            shown = re.findall(r"(?m)^key: (\w+) (\w+),", c.status())
            order = {lines[0]: keys[0].fingerprint, new: key.fingerprint}
            t.equal(shown, [(order[x], "receiving" if i else "sending") for i, x in enumerate(content)],
                    f"keys on {c.name} after round {number}")
        time.sleep(1.5)
    replies = ping.join()
    t.check(gap(replies, start, start + 8.5) < 1, f"no interruption, the longest pause was {gap(replies):.1f} s")
    for c in computers.values():
        c.stop()


@test(secs=5)
def automatic_updates(t):
    """The steps for automatic updates and the script for every night, with a list whose last line has no line break"""
    import enroll
    import updates
    trusted = workshop(t)
    _, keys = follow_setup(t, trusted)
    blocks = section("Updating phones automatically")[1]
    allow = next(b for _, b in blocks if "fetch: true" in b)
    once = next(b for _, b in blocks if "bok update -cert" in b and not b.startswith("#!"))
    script = next(b for _, b in blocks if b.startswith("#!/bin/sh"))
    t.write("trusted/phone.yml", "bok: {}\nstatic_host_map: {\"10.20.30.1\": [\"203.0.113.10:23817\"]}\nlighthouse: {hosts: [\"10.20.30.1\"]}\n" + allow)
    t.write("trusted/passphrase", "\n", 0o600)     # the key of this CA has none
    phones = {name: os.urandom(32) for name in ("tablet", "second", "third")}
    for i, (name, private) in enumerate(phones.items()):
        t.write(f"trusted/{name}.pub", enroll.to_pem("NEBULA X25519 PUBLIC KEY", enroll.x25519(private)))
        os.makedirs(f"{trusted}/phones", exist_ok=True)     # as bok invite leaves it
        r = t.run("bok-cert", "sign", "-name", name, "-networks", f"10.20.30.{50 + i}/24", "-in-pub", f"{name}.pub", "-out-crt", f"phones/{name}.crt", cwd=trusted)
        t.need(r.returncode == 0, r.err)
    r = t.run("sh", "-ec", once, cwd=trusted)
    t.check(r.returncode == 0 and os.path.exists(f"{trusted}/updates/tablet.update"), f"step 4: {r.returncode}, {r.err!r}")
    os.makedirs(f"{trusted}/updates", exist_ok=True)
    sh(f"mount -t tmpfs tmpfs /srv && mkdir /srv/bok-ca && mount --bind {trusted} /srv/bok-ca")
    # rsync and ssh only note what they were told, and copy.
    for name, text in (("rsync", 'for last; do :; done\nhost=${last#root@}; mkdir -p "/srv/${host%%:*}"\nwhile [ $# -gt 1 ]; do case $1 in -*) ;; *) cp "$1" "/srv/${host%%:*}/" ;; esac; shift; done'), ("ssh", 'echo "$@" >>/srv/ssh')):
        t.write(f"path/{name}", f"#!/bin/sh\n{text}\n", 0o755)
    path = t.write("nightly", script, 0o755)
    t.write("trusted/list", "tablet phones\nsecond\nthird phones,family")
    for turn in ("first", "second"):
        r = t.run("sh", path)
        t.equal((r.returncode, sorted(f for f in os.listdir(f"{trusted}/updates") if f.endswith(".update"))), (0, ["second.update", "tablet.update", "third.update"]), f"{turn} night: a package for each line of the list, {r.err!r}")
    for name, groups in (("tablet", ["phones"]), ("second", []), ("third", ["phones", "family"])):
        for host in ("lighthouse1", "lighthouse2"):
            if t.check(os.path.exists(f"/srv/{host}/{name}.update"), f"{host} has the package for {name}"):
                with open(f"/srv/{host}/{name}.update", "rb") as f:
                    o = updates.Package(f.read()).open(phones[name])
                t.equal((sorted(o.cert.groups), o.keys), (sorted(groups), [k.secret for k in keys]), f"{name} on {host}")
    with open("/srv/ssh") as f:
        t.equal(f.read().splitlines(), [f"root@{h} systemctl reload bok" for h in ("lighthouse1", "lighthouse2")] * 2, "the lighthouses are reloaded")


@test(secs=16)
def examples(t):
    """doc/examples: lighthouse, relay and two nodes that only reach each other through the relay"""
    trusted = workshop(t)
    follow_setup(t, trusted)
    # The README's laptop is one of the nodes. The relay has the address from its comment.
    for command in ('bok-cert sign -name "relay" -networks "10.20.30.5/24"', 'bok-cert sign -name "other" -networks "10.20.30.3/24"'):
        t.need(t.run("sh", "-ec", command, cwd=trusted).returncode == 0, command)
    lab = Lab(t, "")
    computers = []
    for name, file, node, address, isolated in (
            ("L", "lighthouse", "lighthouse", "203.0.113.10/24", False), ("R", "relay", "relay", "198.51.100.20/24", False),
            ("A", "node", "laptop", "192.0.2.1/24", True), ("B", "node", "other", "192.0.2.2/24", True)):
        c = Computer(t, lab, name, address, isolated)
        # A second normal node differs only in the names of its files.
        t.write(f"{name}/config.yml", read("doc", "examples", f"{file}.yml").replace("laptop", node))
        c.install(trusted, ["ca.crt", f"{node}.crt", f"{node}.key", "keys"])
        c.shell("sudo sh -c 'chown root:bok /etc/bok/* && chmod 640 /etc/bok/*'")
        c.shell("sudo -u bok bok -test -config /etc/bok/config.yml")
        c.start()
        computers.append(c)
    _, r, a, b = computers
    t.check(a.reaches("10.20.30.1"), "a node reaches the lighthouse")
    t.check(a.reaches("10.20.30.5"), "a node reaches the relay")
    t.check(a.reaches("10.20.30.3") and b.reaches("10.20.30.2"), "the nodes reach each other")
    t.check(len(a.ping("10.20.30.3", 4)) > 10, "steadily")
    through = int(re.search(r"bok.tx.masked: (\d+)", r.status())[1])
    t.check(through > 20, f"the relay passed on their packets: {through}")
    t.equal(lab.capture.select(src="192.0.2.1", dst="192.0.2.2"), [], "direct packets that arrived")
    t.check("bok0" in a.shell("ip link").out, "the device has the name from the example")
    for c in computers:
        c.stop()
