"""libbok.so for the tests: a client for libhost.py, and a node that runs in it."""
import json
import os
import socket
import subprocess
import sys
import threading

import lab as lab_module
from harness import Abort

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = ("bok_generate_network_key", "bok_generate_node_keys")


class Pending:
    """The answer to a command that may still be running."""

    def __init__(self, host, what):
        self.host, self.what = host, what
        self.event, self.data = threading.Event(), None

    def done(self):
        return self.event.is_set()

    def get(self, seconds=30):
        if not self.event.wait(seconds):
            raise Abort(f"no answer after {seconds} s: {self.what}")
        if "error" in self.data:
            raise Abort(f"{self.what}: {self.data['error']}, see {self.host.name}.host.log")
        self.seconds = self.data["seconds"]
        return self.data["value"]


class Host:
    """A process that has loaded the library.

    trace   records system calls, see trace.py. calls() returns them, delay() slows them down
    prefix  a command in front, for example to enter a network namespace
    """

    def __init__(self, t, name="host", prefix=(), trace=False, load=True, env=None, libbok=None):
        self.t, self.name = t, name
        ours, theirs = socket.socketpair()
        # A library in Python is the suite's own model of a phone, which takes the place of libhost.py.
        libbok = libbok or t.libbok
        script = [libbok, f"{t.root}/build/libbok/libbok.so"] if libbok.endswith(".py") else [f"{HERE}/libhost.py", libbok]
        command = [sys.executable, "-B", *script, str(theirs.fileno())]
        self.trace_path, self.control_path = t.path(f"{name}.trace"), t.path(f"{name}.control")
        if trace:
            self.delay({})
            command = [sys.executable, "-B", f"{HERE}/trace.py", self.trace_path, self.control_path, *command]
        self.log_path = t.path(f"{name}.host.log")
        with open(self.log_path, "ab") as log:
            self.proc = subprocess.Popen([*prefix, *command], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                         pass_fds=[theirs.fileno()], env={**os.environ, **(env or {})})
        theirs.close()
        self.channel, self.next, self.pending = ours, 0, {}
        self.lock = threading.Lock()
        self.traced = trace
        threading.Thread(target=self._read, daemon=True).start()
        if load:
            self.do("load")

    def _read(self):
        buffer = b""
        while True:
            try:
                data = self.channel.recv(1 << 20)
            except OSError:
                data = b""
            if not data:
                break
            buffer += data
            *lines, buffer = buffer.split(b"\n")
            for line in lines:
                a = json.loads(line)
                p = self.pending.pop(a["id"])
                p.data = a
                p.event.set()
        for p in list(self.pending.values()):
            p.data = {"error": "the process has ended"}
            p.event.set()

    def begin(self, op, *args, what=None):
        """Sends a command and returns at once."""
        with self.lock:
            self.next += 1
            p = self.pending[self.next] = Pending(self, what or op)
            self.channel.sendall((json.dumps({"id": self.next, "op": op, "args": args}) + "\n").encode())
        return p

    def do(self, op, *args, seconds=30):
        return self.begin(op, *args).get(seconds)

    def begin_call(self, function, *args):
        p = self.begin("call", function, args, what=function)
        inner = p.get

        def get(seconds=30):
            value = inner(seconds)
            if value and function not in SECRET:
                self.t.outputs.append((function, value.encode()))
            return value
        p.get = get
        return p

    def call(self, function, *args, seconds=30):
        return self.begin_call(function, *args).get(seconds)

    def json(self, function, *args):
        """Calls a function whose result is a JSON object in one line."""
        text = self.call(function, *args)
        self.t.need(text is not None, f"{function} returns a text")
        value = json.loads(text)
        self.t.check(isinstance(value, dict) and "\n" not in text, f"{function} returns one object in one line")
        return value

    def check(self, *args):
        return self.json("bok_check", *args)

    def status(self):
        return self.json("bok_status")

    def alive(self):
        return self.proc.poll() is None

    def delay(self, delays):
        with open(self.control_path + ".new", "w") as f:
            json.dump(delays, f)
        os.rename(self.control_path + ".new", self.control_path)

    def calls(self, *names, since=0.0):
        with open(self.trace_path) as f:
            entries = [json.loads(x) for x in f if x.endswith("\n")]
        return [e for e in entries if e["time"] >= since and (not names or e["name"] in names)]

    def end(self):
        """Ends the process. Returns its exit code."""
        if self.alive():
            try:
                self.begin("exit")
            except OSError:
                pass
        try:
            return self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()

    def errors(self):
        """What the library or the Go runtime wrote to the standard error output."""
        with open(self.log_path, errors="replace") as f:
            return f.read()


def pki_texts(t, name, ca="ca"):
    """The argument pki with the certificates of this run."""
    def read(path):
        with open(f"{t.pki}/{path}") as f:
            return f.read()
    return {"ca": read(f"{ca}.crt"), "cert": read(f"{name}.crt"), "key": read(f"{name}.key")}


class LibraryNode(lab_module.Node):
    """A node of a lab that runs as a library. It offers what Node offers."""

    host = None
    blocking = False
    trace = False
    pki = None
    environment = None

    def defaults(self, *args):
        super().defaults(*args)
        self.pki = pki_texts(self.t, lab_module.CERTS[self.name])
        # The app passes certificates and keys separately, and needs no control socket.
        for name in ("pki", "local_api", "tun"):
            del self.config[name]
        self.config["bok"] = {}

    def arguments(self):
        for k in self.keys:
            self.t.add_key(k)
        return [json.dumps(self.config), "".join(k.text + "\n" for k in self.keys), json.dumps(self.pki)]

    def write(self):
        pass

    def launch(self):
        """Starts the foreign process, without a node."""
        prefix = ["ip", "netns", "exec", self.name]
        if self.offset is not None:
            self.set_clock(self.offset)
            prefix += [sys.executable, "-B", f"{HERE}/clock.py", f"/run/{self.name}.offset", f"/run/{self.name}.pid"]
        self.host = Host(self.t, self.name, prefix, self.trace, env=self.environment)
        self.proc = self.host.proc
        self.pid = self.proc.pid
        return self.host

    def tun(self):
        """Creates the device as Android does and returns its descriptor in the other process.
        Nebula on Linux takes it for granted that the device of a given descriptor is tun0."""
        fd = self.host.do("tun", "tun0", self.blocking)
        self.lab.ip(self.name, [f"addr replace {self.vpn}/24 dev tun0", "link set tun0 mtu 1300 up"])
        return fd

    def open_log(self):
        return self.host.do("open", self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)

    def start(self, wait=True, prefix=()):
        if not self.host or not self.host.alive():
            self.launch()
        self.starts += 1
        fd, log = self.tun(), self.open_log()
        error = self.host.call("bok_start", *self.arguments(), fd, log)
        self.host.do("close", log)
        self.t.need(error is None, f"bok_start of {self.name}: {error}")

    def ready(self, seconds=15):
        self.t.need(self.host.status()["state"] == "running", f"library node {self.name} runs")

    def stop(self, number=None, seconds=15):
        if self.host and self.host.alive():
            ran = self.host.status()["state"] == "running"
            self.host.call("bok_stop", seconds=seconds)
            state = self.host.status()
            self.t.equal(state["state"], "stopped", f"state of {self.name} after bok_stop")
            # A node that ended by itself before keeps its reason.
            self.t.check(not ran or state["reason"] is None, f"reason after a normal stop of {self.name}: {state['reason']}")
        return self.host.end() if self.host else None

    def kill(self):
        self.proc.kill()
        self.proc.wait()

    def reload(self, wait=True):
        error = self.host.call("bok_reload", *self.arguments())
        self.t.equal(error, None, f"reload of {self.name}")

    def status(self):
        s = self.host.status()
        self.t.need(s["bok"] is not None, f"{self.name} has a status: {s['state']}, {s['reason']}")
        return s["bok"]

    def peers(self):
        return self.host.status()["peers"]


# --- configurations and certificates for tests without a lab ---

def base_config(**extra):
    """A small configuration of a phone, as a structure."""
    c = {"static_host_map": {"10.20.30.10": ["192.0.2.10:23817"]},
         "lighthouse": {"am_lighthouse": False, "hosts": ["10.20.30.10"]},
         "listen": {"host": "0.0.0.0", "port": 0},
         "firewall": {d: [{"port": "any", "proto": "any", "host": "any"}] for d in ("outbound", "inbound")},
         "bok": {}}
    return lab_module.merge(c, extra)


def put(config, path, value):
    """Sets the option a.b.c in a copy of a configuration."""
    config = json.loads(json.dumps(config))
    *parents, last = path.split(".")
    at = config
    for p in parents:
        at = at.setdefault(p, {})
    at[last] = value
    return config


def run_cert(t, offset, *args):
    """bok-cert with a wrong clock, for certificates of another time."""
    t.write("cert.offset", str(offset))
    r = t.run(sys.executable, "-B", f"{HERE}/clock.py", t.path("cert.offset"), t.path("cert.pid"), t.bok_cert, *args)
    t.need(r.returncode == 0, f"bok-cert {args}: {r.out}{r.err}")


def authority(t, name, offset=-3600, duration="8760h", *options):
    run_cert(t, offset, "ca", "-name", name, "-duration", duration, "-out-crt", t.path(name + ".crt"),
             "-out-key", t.path(name + ".key"), *options)
    return t.path(name)


def sign(t, name, ca=None, offset=0, *options, number=7):
    """Returns the argument pki as a structure."""
    ca = ca or f"{t.pki}/ca"
    for suffix in (".crt", ".key"):
        if os.path.exists(t.path(name + suffix)):
            os.unlink(t.path(name + suffix))
    run_cert(t, offset, "sign", "-ca-crt", ca + ".crt", "-ca-key", ca + ".key", "-name", name, "-networks", f"10.20.30.{number}/24",
             "-out-crt", t.path(name + ".crt"), "-out-key", t.path(name + ".key"), *options)
    texts = {}
    for field, path in (("ca", ca + ".crt"), ("cert", t.path(name + ".crt")), ("key", t.path(name + ".key"))):
        with open(path) as f:
            texts[field] = f.read()
    t.add_pem(f"key of {name}", texts["key"])
    return texts
