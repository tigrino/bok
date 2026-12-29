"""Registration of tests, and what a single test can use."""
import json
import os
import subprocess
import time
from dataclasses import dataclass

TESTS = {}


@dataclass
class Test:
    name: str
    func: object
    timeout: int
    secs: int       # expected duration, long tests start first
    cost: int       # share of the machine, 0 for tests that mostly wait
    namespace: bool
    doc: str
    default: bool


def test(secs=10, timeout=None, cost=1, namespace=True, default=True):
    """Registers a function. test_attack.replay_same becomes the test attack.replay_same."""
    def register(func):
        name = func.__module__.removeprefix("test_") + "." + func.__name__
        TESTS[name] = Test(name, func, timeout or secs * 4 + 60, secs, cost, namespace,
                           (func.__doc__ or "").strip(), default)
        return func
    return register


class Skip(Exception):
    pass


class Abort(Exception):
    """A test cannot continue."""


class T:
    """The context of one running test."""

    def __init__(self, name, env):
        self.name = name
        self.dir = env["dir"]
        self.bok = env["bok"]
        self.bok_cert = env["bok_cert"]
        self.nebula = env["nebula"]
        self.pki = env["pki"]
        self.failures = []
        self.notes = {}
        self.secrets = {}   # description -> bytes that must not appear in any output
        self.outputs = []   # (where, bytes) from finished commands
        self.lab = None
        self.checks = 0

    def check(self, ok, message):
        self.checks += 1
        if not ok:
            self.failures.append(message)
            print("FAILED CHECK:", message, flush=True)
        return bool(ok)

    def equal(self, got, want, what):
        return self.check(got == want, f"{what}: expected {want!r}, got {got!r}")

    def need(self, ok, message):
        """A precondition. Without it the rest of the test has no meaning."""
        if not self.check(ok, message):
            raise Abort(message)

    def note(self, **values):
        """Facts for the result line, measured values above all."""
        self.notes.update(values)
        print("note:", json.dumps(values, default=str), flush=True)

    def skip(self, reason):
        raise Skip(reason)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, content, mode=0o640):
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content if isinstance(content, bytes) else content.encode())
        os.chmod(path, mode)
        return path

    def run(self, *command, timeout=30, input=None, **options):
        """Runs a program to its end. The output is searched for secrets later."""
        try:
            r = subprocess.run(command, capture_output=True, timeout=timeout, input=input, **options)
        except subprocess.TimeoutExpired as e:
            self.outputs.append((" ".join(command), (e.stdout or b"") + (e.stderr or b"")))
            raise Abort(f"no end after {timeout} s: {' '.join(command)}") from None
        # The output of keygen is a key by purpose, the only one of all commands.
        self.outputs.append((" ".join(command), r.stderr if command[1:] == ("keygen",) else r.stdout + r.stderr))
        r.out, r.err = r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
        return r

    def add_key(self, key):
        """Every form in which a network key could leak."""
        for label, raw in (("secret", key.secret), ("K_outer", key.outer),
                           ("K_inner", key.inner), ("K_seal", key.seal_key)):
            self.secrets.update(forms(f"{label} of key {key.fingerprint}", raw))
        return key

    def wait(self, condition, seconds, what, step=0.1):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if value := condition():
                return value
            time.sleep(step)
        self.check(False, f"not within {seconds} s: {what}")
        return None


def forms(label, raw):
    """The texts under which bytes may appear in an output."""
    import base64
    return {
        f"{label}, raw": raw,
        f"{label}, hex": raw.hex().encode(),
        # Without the end, so that missing padding makes no difference.
        f"{label}, base64": base64.b64encode(raw)[:-2],
        f"{label}, url base64": base64.urlsafe_b64encode(raw)[:-2],
        # A part is as bad as the whole.
        f"{label}, first 8 bytes hex": raw[:8].hex().encode(),
        f"{label}, last 8 bytes hex": raw[-8:].hex().encode(),
        f"{label}, start of base64": base64.b64encode(raw)[:12],
        f"{label}, printed by Go": " ".join(str(b) for b in raw[:6]).encode(),
        f"{label}, printed by Go with commas": ", ".join(str(b) for b in raw[:6]).encode(),
        f"{label}, printed by Go as hex": ", ".join(f"0x{b:x}" for b in raw[:4]).encode(),
    }


def find_secrets(secrets, content):
    low = content.lower()
    return sorted({name for name, s in secrets.items()
                   if s in content or (b"hex" in name.encode() and s.lower() in low)})
