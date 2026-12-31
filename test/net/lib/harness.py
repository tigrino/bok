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
    library: bool   # needs libbok.so
    previous: bool  # needs Bok 1.0.0, 1.1.0 or 1.2.0


def test(secs=10, timeout=None, cost=1, namespace=True, default=True, library=False, previous=False):
    """Registers a function. test_attack.replay_same becomes the test attack.replay_same."""
    def register(func):
        # test_lib_check.py and test_lib_node.py both belong to the group lib.
        name = func.__module__.split("_")[1] + "." + func.__name__
        TESTS[name] = Test(name, func, timeout or secs * 4 + 60, secs, cost, namespace,
                           (func.__doc__ or "").strip(), default,
                           library or name.startswith("lib."), previous)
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
        self.libbok = env["libbok"]
        self.root = env["root"]
        self.previous = env["previous"]  # directory with bin/bok and libbok/libbok.so of 1.0.0, or None
        self.release_110 = env["release_110"]  # the same of 1.1.0
        self.release_120 = env["release_120"]
        self.race = env["race"]     # the program was built with the race detector, which needs far more memory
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
        # Nebula splits some values at commas, slashes or colons before it quotes them.
        body = key.text[5:]
        for i in range(len(body) - 9):
            self.secrets[f"10 characters of key {key.fingerprint} from {i}"] = body[i:i + 10].encode()
        return key

    def add_pem(self, label, pem):
        """A private key in PEM form: the start and the end of each of its lines."""
        body = [x.strip() for x in pem.splitlines() if x.strip() and not x.startswith("-----")]
        for i, line in enumerate(body, 1):
            if len(line) >= 16:
                for at in {*range(0, len(line) - 13, 5), len(line) - 14}:
                    self.secrets[f"{label}, line {i} from {at}"] = line[at:at + 14].encode()
        return pem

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
    """Names of the secrets in a text. Upper and lower case do not matter, since Nebula changes
    some values before it prints them."""
    low = content.lower()
    return sorted(name for name, s in secrets.items() if s.lower() in low)
