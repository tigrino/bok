#!/usr/bin/env python3
"""The suite's own "bok update" and its own lighthouse with updates, a model of the sections 17.5 to 17.8 of
doc/DESIGN.md. It takes the place of the program, so that the tests can be tried without it:

    test/net/run --bok test/net/lib/model_update.py 'updates.*'

Everything else goes to the program that BOK_REAL names, by default build/bin/bok. BOK_MODEL_FAULTS contains
mistakes, separated by commas, that the tests must find. The lighthouse consists of peer.py and has neither a tun
device nor a firewall. The model reads no encrypted CA key.
"""
import ctypes
import fcntl
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path[:0] = [HERE]
sys.dont_write_bytecode = True

import enroll  # noqa: E402
import names  # noqa: E402
import updates  # noqa: E402
import wire  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
REAL = os.environ.get("BOK_REAL") or f"{ROOT}/build/bin/bok"
FAULTS = os.environ.get("BOK_MODEL_FAULTS", "").split(",")
DAY = 86400


class Stop(Exception):
    def __init__(self, text, code=1):
        super().__init__(text)
        self.code = code


def minute(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


# --- bok update, section 17.5 ---

def duration(text):
    m = re.fullmatch(r"([+-]?)((?:\d+(?:\.\d+)?(?:h|m|s|ms))+|0)", text)
    if not m:
        raise Stop(f"invalid value {text!r}", 2)
    unit = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return (-1 if m[1] == "-" else 1) * sum(float(n) * unit[u] for n, u in re.findall(r"([\d.]+)(ms|h|m|s)", m[2]))


def parse_flags(args):
    flags = {"cert": None, "groups": None, "template": None, "out": None, "duration": "8760h", "renew-after": "720h",
             "ca-crt": "ca.crt", "ca-key": "ca.key", "keys": "keys", "ca-passphrase-file": None}
    while args and args[0].startswith("-") and args[0] != "--":
        name, equal, value = args.pop(0).lstrip("-").partition("=")
        if name not in flags:
            raise Stop(f"flag provided but not defined: -{name}", 2)
        if not equal:
            if not args:
                raise Stop(f"flag needs an argument: -{name}", 2)
            value = args.pop(0)
        flags[name] = value
    if args:
        raise Stop("update accepts no arguments", 2)
    for name in ("cert", "groups", "template", "out"):
        if flags[name] is None or not flags[name] and name != "groups":
            raise Stop(f"-{name} is missing", 2)
    if not flags["out"].endswith(".update"):
        raise Stop("-out: the name must end in .update", 2)
    if (renew := duration(flags["renew-after"])) <= 0:
        raise Stop("-renew-after: must be positive", 2)
    if (length := duration(flags["duration"])) <= renew:
        raise Stop("-duration: must be longer than -renew-after", 2)
    return flags, int(length), int(renew)


def read(path, limit=65536, secret=False, what=None):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise Stop(f"{path}: {e.strerror.lower()}") from None
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode):
            raise Stop(f"{path}: not a regular file")
        if secret and s.st_mode & 6:
            raise Stop(f"{path}: accessible to all users (mode {s.st_mode & 0o777:04o})")
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise Stop(f"{path}: larger than {limit // 1024} KiB")
    return raw


def certificates(path, raw, ca):
    try:
        found = [enroll.parse_cert(2 if label.endswith("V2") else 1, body) for label, body in enroll.from_pem(raw.decode()) if "CERTIFICATE" in label]
    except (ValueError, KeyError, StopIteration, IndexError):
        found = []
    if ca and len(found) > 4:
        raise Stop(f"{path}: more than four certificates")
    if not found or any(c.is_ca != ca for c in found):
        raise Stop(f"{path}: " + ("no certificate of a CA" if ca else "no certificate of a node"))
    return found


def replace(path, raw, mode):
    with open(f"{path}.tmp", "wb") as f:
        os.fchmod(f.fileno(), mode)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if "direct" in FAULTS:
        os.unlink(f"{path}.tmp")
        with open(path, "wb") as f:
            f.write(raw[:len(raw) // 2])
            f.flush()
            time.sleep(0.02)
            f.write(raw[len(raw) // 2:])
        return
    try:
        os.rename(f"{path}.tmp", path)
    except OSError:
        os.unlink(f"{path}.tmp")
        raise


def decrypt(raw, passphrase):
    """The CA key as bok-cert -encrypt writes it: Argon2id by the program openssl, and AES-256-GCM."""
    from peer import gcm
    passphrase = passphrase or os.environb.get(b"NEBULA_CA_PASSPHRASE")
    if not passphrase:
        raise Stop("CA key: needs a passphrase")
    outer = dict(enroll._protobuf(raw))
    p = dict(enroll._protobuf(dict(enroll._protobuf(outer[1]))[2]))
    r = subprocess.run(["openssl", "kdf", "-binary", "-keylen", "32", "-kdfopt", f"hexpass:{passphrase.hex()}", "-kdfopt", f"hexsalt:{p[5].hex()}", "-kdfopt", f"iter:{p[3]}", "-kdfopt", f"memcost:{p[2]}", "-kdfopt", f"lanes:{p[4]}", "ARGON2ID"], capture_output=True)
    nonce, sealed = outer[2][:12], outer[2][12:]
    plain = gcm(r.stdout, int.from_bytes(nonce[4:], "big"), sealed, opened=True, start=nonce[:4]) if r.returncode == 0 else None
    if not plain:
        raise Stop("CA key: wrong passphrase or damaged file")
    return plain


def check_template(text, keys, ca, cert):
    """As bok_check, with a CA and a node key that exist only for this. Returns the settings and the warnings."""
    if re.search(r"bok1:[\w+/-]{10}|PRIVATE KEY|bokstate1:", text):
        raise Stop("template: contains a secret")
    lib = ctypes.CDLL(os.environ.get("BOK_MODEL_LIBRARY") or f"{ROOT}/build/libbok/libbok.so")
    lib.bok_check.restype, lib.bok_check.argtypes = ctypes.c_void_p, [ctypes.c_char_p] * 3
    node = os.urandom(32)
    own = enroll.Authority("check", start=cert.not_before, end=cert.not_after)
    c = own.issue(cert.name, enroll.x25519(node), cert.not_before, cert.not_after, cert.networks, cert.groups, unsafe=cert.unsafe)
    pki = {"ca": own.cert.pem, "cert": c.pem, "key": enroll.to_pem("NEBULA X25519 PRIVATE KEY", node)}
    r = json.loads(ctypes.string_at(lib.bok_check(text.encode(), keys, json.dumps(pki).encode())))
    if "error" in r:
        raise Stop(f"template: {r['error']}")
    import simple_yaml
    try:
        config = json.loads("\n".join(x for x in text.splitlines() if not x.startswith("#")))
    except ValueError:
        config = simple_yaml.load(text)
    for name in ("ca", "cert", "key"):
        if name in (config.get("pki") or {}):
            raise Stop(f"template: pki.{name} must not be set, the package contains it")
    if "logging" in config and "logging" not in FAULTS:
        raise Stop("template: logging must not be set")
    if "fetch" not in (config.get("bok_updates") or {}) and "fetch" not in FAULTS:
        raise Stop("template: bok_updates.fetch is missing, the node would never ask again. Set it to true, or to false to end its updates")
    if not isinstance(config["bok_updates"]["fetch"], bool):
        raise Stop("template: config:1: bok_updates.fetch: must be true or false")
    warnings = list(r["warnings"])
    if not config["bok_updates"]["fetch"]:
        warnings.append("bok_updates.fetch is false, this is the last package that the node takes")
    return config, warnings


def update(args):
    flags, length, renew = parse_flags(args)
    folders = []
    for path in sorted({os.path.realpath(os.path.dirname(flags[x]) or ".") for x in ("cert", "out")}):
        try:
            folders.append(os.open(path, os.O_RDONLY | os.O_DIRECTORY))
        except OSError as e:
            raise Stop(f"{path}: {e.strerror.lower()}") from None
        end = time.monotonic() + 300
        while "no lock" not in FAULTS:
            try:
                fcntl.flock(folders[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > end:
                    raise Stop(f"{path}: is locked by another program") from None
                time.sleep(0.05)
    now, out, record = int(time.time()), flags["out"], flags["cert"]
    if os.path.realpath(record) in [os.path.realpath(out + x) for x in ("", ".tmp", ".state", ".state.tmp")]:
        raise Stop("-cert: is one of the files that are written for -out", 2)
    ca_raw, key_raw, keys, template = read(flags["ca-crt"]), read(flags["ca-key"], secret=True), read(flags["keys"], secret=True), read(flags["template"], 32768).decode()
    before = read(record)
    if flags["ca-passphrase-file"]:
        flags["ca-passphrase-file"] = read(flags["ca-passphrase-file"], secret=True).split(b"\n")[0]
    cas, certs = certificates(flags["ca-crt"], ca_raw, True), certificates(record, before, False)
    signer, present = cas[0], certs[0]
    if signer.not_after < now:
        raise Stop("CA certificate: expired")
    if any(c.curve for c in cas):
        raise Stop("CA certificate: uses the curve P256, updates need Curve25519")
    if any(c.curve for c in certs):
        raise Stop(f"{record}: uses the curve P256, updates need Curve25519")
    if any(c.public != present.public or not updates.same_networks(c, present) for c in certs):
        raise Stop(f"{record}: the certificates belong to different nodes")
    if not names.Pool(cas).accepts(present):
        raise Stop(f"certificate: was not issued by a CA in {flags['ca-crt']}")
    if present.not_after < now:
        raise Stop("certificate: expired, this node needs an invitation")
    label, seed = enroll.from_pem(key_raw.decode())[0]
    secrets = [wire.parse_key(x.strip()) for x in keys.decode().splitlines() if x.strip() and not x.startswith("#")]
    if not secrets or None in secrets:
        raise Stop(f"{flags['keys']}: not a bok1 key")
    if "ENCRYPTED" not in label and enroll.ed25519_public(seed[:32]) != signer.public:
        raise Stop("CA key: does not belong to the first CA certificate")

    groups = [g.strip() for g in flags["groups"].split(",")] if flags["groups"] else []
    if "" in groups:
        raise Stop(f"groups: entry {groups.index('') + 1} is empty")
    end = min(now + length, signer.not_after if "beyond the CA" not in FAULTS else 1 << 40)
    old = now - present.not_before > renew and not (present.not_after >= signer.not_after and end >= signer.not_after and "always renews" not in FAULTS)
    new = None

    def opened():
        """The CA key. Its passphrase is asked for only if something is signed."""
        return enroll.Authority(seed=(decrypt(seed, flags["ca-passphrase-file"]) if "ENCRYPTED" in label else seed)[:32], cert=signer)
    if set(groups) != set(present.groups) or present.issuer != signer.fingerprint.hex() or old:
        start, authority = max(now - 300, signer.not_before), opened()
        if present.version == 1:
            new = names.issue_v1(authority, present.name, present.public, start, end, present.networks, groups)
        else:
            new = authority.issue(present.name, present.public, start, end, present.networks, groups, unsafe=present.unsafe)
    cert = new or present
    if now < present.not_before and "clock" not in FAULTS:
        raise Stop(f"clock: behind the present certificate. If the clock was wrong before, remove the first certificate from {record} and block it")
    config, warnings = check_template(template, keys, signer, cert)
    if cert.fingerprint.hex() in (blocked := (config.get("pki") or {}).get("blocklist") or ()) or present.fingerprint.hex() in blocked:
        raise Stop("certificate: is on the block list of the template")
    if cert.not_after >= signer.not_after and now + length > signer.not_after:
        warnings.append(f"the certificate ends with the CA {json.dumps(signer.name)} on {minute(signer.not_after)}, before the validity that was asked for")
    elif new and new.not_after < present.not_after:
        warnings.append(f"the new certificate ends before the present one, on {minute(new.not_after)} instead of {minute(present.not_after)}")

    def plain(created):
        return enroll.content(present.public, cas, cert, secrets, template, created)
    last, state = 0, None
    try:
        with open(f"{out}.state") as f:
            word, state, digest = f.read().split()
        state = int(state) if word == "bokupdate1" else None
        last = state or 0
    except (OSError, ValueError):
        state = None
    try:
        with open(out, "rb") as f:
            p = updates.Package(f.read(updates.LARGEST + 1))
        in_file = p.created
        if p.node == present.public:
            p.verify(cas)
            last = max(last, p.created)
    except (OSError, enroll.EnrollError):
        in_file = None
    if not new and state and state == in_file and digest == updates.content_hash(plain(state), state):
        for w in warnings:
            print("Warning:", w, file=sys.stderr)
        print(f"Nothing to do: {out}, certificate valid until {minute(present.not_after)}")
        return 3
    created = max(now, last + 1) if "time" not in FAULTS else now
    if created > now + DAY:
        raise Stop(f"clock: the last package was made at {minute(last)}, more than a day in the future")
    raw = updates.package(authority if new else opened(), present.public, None, None, plain=plain(created), created=created)
    if len(raw) > updates.LARGEST:
        raise Stop("the package is too large")
    removed = []
    if new:
        kept = [c for c in certs if c.not_after > now - 365 * DAY or "keeps all" in FAULTS]
        removed = [c for c in certs if c not in kept]
        if read(record) != before:
            raise Stop(f"{record}: was changed by another program")
        replace(os.path.realpath(record), "".join(c.pem for c in ([new, *kept] if "forgets" not in FAULTS else [new])).encode(), 0o644)
    replace(out, raw, 0o644)
    replace(f"{out}.state", f"bokupdate1 {created} {updates.content_hash(plain(created), created)}\n".encode(), 0o600)
    for w in warnings:
        print("Warning:", w, file=sys.stderr)
    print(f"{'Certificate' if new else 'Present certificate'}: {record}, fingerprint {cert.fingerprint.hex()}, valid until {minute(cert.not_after)}")
    for c in removed:
        print(f"Removed:     {c.fingerprint.hex()}")
    print(f"Package:     {out}, {len(raw)} bytes, created {minute(created)}")
    return 0


# --- the lighthouse, sections 17.7 and 17.8 ---

class Directory:
    """What a lighthouse reads at the start and in a reload."""

    def __init__(self, path, cas, now=None):
        self.path, self.packages, self.files = path, {}, []
        now, used, best = time.time() if now is None else now, 0, {}
        try:
            found = sorted(os.listdir(path)) if path else ()
        except OSError as e:
            found = ()
            self.files.append({"file": path, "problem": e.strerror.lower()})
        for name in found:
            if not name.endswith(".update"):
                continue
            try:
                full = f"{path}/{name}"
                if stat.S_ISDIR(os.lstat(full).st_mode):
                    continue
                fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise OSError("not a regular file")
                    raw = f.read(updates.LARGEST + 1)
                p = updates.Package(raw)
                p.verify(cas)
                if p.created > now + DAY and "future" not in FAULTS:
                    raise OSError("made in the future")
                if len(self.packages) >= 4096 or used + len(raw) > 16 << 20:
                    raise OSError("too many files")
                used += len(raw)
                if p.node in best and best[p.node][0] >= p.created:
                    raise OSError("another file for the same node is newer")
                if p.node in best:
                    self.files.append({"file": best[p.node][1], "problem": "another file for the same node is newer"})
                best[p.node], self.packages[p.node] = (p.created, name), raw
            except (OSError, enroll.EnrollError) as e:
                self.files.append({"file": name, "problem": str(e)})


class Lighthouse:
    def __init__(self, path):
        from peer import Peer
        self.config_path = path
        self.read()
        with open(self.config["pki"]["key"]) as f:
            private = enroll.from_pem(f.read())[0][1]
        with open(self.config["pki"]["cert"]) as f:
            cert = certificates("", f.read().encode(), False)[0]

        class Here:
            pass
        lab = Here()
        lab.key, lab.inside = self.keys, lambda place, func: func()
        self.asked, self.since = {}, int(time.time())
        self.peer = Peer(lab, cert, private, port=self.config["listen"]["port"], names=self.question)

    def read(self):
        """Returns whether all files could be used."""
        with open(self.config_path) as f:
            self.config = json.load(f)
        with open(self.config["bok"]["key_file"]) as f:
            self.keys = [wire.Key(wire.parse_key(x)) for x in f.read().split()]
        if hasattr(self, "peer"):
            self.peer.key = self.keys
        with open(self.config["pki"]["ca"]) as f:
            self.cas = certificates("", f.read().encode(), True)
        path, wrong = (self.config.get("bok_updates") or {}).get("directory"), False
        if path is not None and not path.startswith("/"):
            print('level=ERROR msg="The bok_updates section cannot be used, the previous settings stay active" subsystem=bok', flush=True)
            path, wrong = self.directory.path, True
        self.directory = Directory(path, self.cas)
        self.blocked = set((self.config.get("pki") or {}).get("blocklist") or ())
        for f in self.directory.files:
            print(f'level=WARN msg="A file with an update cannot be used" subsystem=bok file={f["file"]} error={json.dumps(f["problem"])}', flush=True)
        if self.directory.path:
            print(f'level=INFO msg="Updates are handed out" subsystem=bok packages={len(self.directory.packages)} directory={self.directory.path}', flush=True)
        return not self.directory.files and not wrong

    def question(self, tunnel, raw):
        if tunnel.cert.fingerprint.hex() in self.blocked and "blocked" not in FAULTS:
            return ()
        q = updates.parse_question(raw)
        if not q:
            return ()
        self.asked[tunnel.cert.public] = tunnel.cert, q, int(time.time())
        data = self.directory.packages.get(tunnel.cert.public)
        if "for all" in FAULTS and data is None:
            data = next(iter(self.directory.packages.values()), None)
        out = updates.answer(data, raw, FAULTS)
        return [out] if out else ()

    def report(self):
        nodes = []
        for key in {*self.asked, *self.directory.packages}:
            cert, q, at = self.asked.get(key, (None, None, None))
            raw = self.directory.packages.get(key)
            nodes.append({"key": key.hex(), "name": cert and "".join(x if x.isprintable() else "\ufffd" for x in cert.name), "addrs": [n.split("/")[0] for n in cert.networks] if cert else [], "fingerprint": cert and cert.fingerprint.hex(), "expires": cert and updates.stamp(cert.not_after),
                          "offered": raw and updates.stamp(int.from_bytes(raw[40:44], "big")), "used": updates.stamp(q.used) if q and q.used else None, "problem": q and (updates.WORDS.get(q.problem, f"code {q.problem}") if q.problem else None),
                          "problem_with": updates.stamp(q.when) if q and q.when else None, "asked": updates.stamp(at)})
        return {"since": updates.stamp(self.since), "directory": self.directory.path, "nodes": sorted(nodes, key=lambda n: (n["name"] or "", n["key"])), "files": self.directory.files}

    def command(self, args):
        """Exit code and output."""
        if args[0] == "version":
            return 0, "model\n"
        if args[0] == "reload":
            return (0, "reloaded\n") if self.read() or "silent reload" in FAULTS else (1, "reloaded with errors\n")
        if args[0] == "bok-updates":
            r = self.report()
            if "-json" in args:
                return 0, json.dumps(r) + "\n"
            lines = [f"packages: {len(self.directory.packages)} in {r['directory']}, questions since {r['since']}" if r["directory"] else f"packages: no directory, questions since {r['since']}"]
            for n in r["nodes"]:
                name = n["name"] if re.fullmatch(r"[\w.-]+", n["name"] or "") else json.dumps(n["name"]) if n["name"] else "-"
                pairs = [("until", n["expires"]), ("offered", n["offered"]), ("used", n["used"]), ("asked", n["asked"]), ("problem", n["problem"]), ("with", n["problem_with"]), ("key", None if n["name"] else n["key"])]
                lines.append("  ".join([name, ", ".join(n["addrs"]) or "-", *(f"{k} {v}" for k, v in pairs if v)]))
            return 0, "\n".join(lines + [f'file "{f["file"]}"  problem {f["problem"]}' for f in r["files"]]) + "\n"
        return 1, f"unknown command {args[0]}\n"

    def serve(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        path = self.config["local_api"]["control"]["socket"]
        if os.path.exists(path + ".model"):
            os.unlink(path + ".model")
        s.bind(path + ".model")
        s.listen(8)
        signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
        signal.signal(signal.SIGHUP, lambda *_: threading.Thread(target=self.read).start())
        while True:
            c = s.accept()[0]
            code, out = self.command(json.loads(c.recv(1 << 16)))
            c.sendall(json.dumps([code, out]).encode())
            c.close()


def control(args):
    """bok ctl for the own lighthouse. False if there is none at this socket."""
    if args[:1] != ["-socket"] or not os.path.exists(args[1] + ".model"):
        return False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(args[1] + ".model")
    except ConnectionError:
        os.unlink(args[1] + ".model")
        return False
    s.sendall(json.dumps(args[2:]).encode())
    raw = b""
    while part := s.recv(1 << 20):
        raw += part
    code, out = json.loads(raw)
    sys.stdout.write(out)
    sys.stdout.flush()
    os._exit(code)


def check_section(text):
    """Line and error of the section bok_updates, or None, and its warnings in the program."""
    import simple_yaml
    lines = text.splitlines()
    first = next((i for i, x in enumerate(lines) if x.startswith("bok_updates:")), None)
    if first is None:
        return None, []
    end = next((i for i in range(first + 1, len(lines)) if lines[i] and not lines[i].startswith((" ", "#"))), len(lines))
    section = simple_yaml.load("\n".join(lines[first:end]))["bok_updates"]
    if not isinstance(section, dict):
        return f"{first + 1}: bok_updates: must be a mapping", []
    line = {name: next((i + 1 for i in range(first, end) if re.search(rf"\b{name}:", lines[i])), first + 1) for name in section}
    for name in sorted(set(section) - {"fetch", "directory"}):
        return f"{line[name]}: bok_updates.{name}: unknown option", []
    fetch, directory = section.get("fetch", False), section.get("directory", "/")
    fetch = {"True": True, "False": False}.get(fetch, fetch) if isinstance(fetch, str) else fetch
    if not isinstance(fetch, bool):
        return f"{line['fetch']}: bok_updates.fetch: must be true or false", []
    if not isinstance(directory, str) or not directory.startswith("/"):
        return f"{line['directory']}: bok_updates.directory: must be an absolute path", []
    warnings = ["bok_updates.fetch is ignored, only the library fetches updates"] if fetch else []
    if "directory" in section and not re.search(r"am_lighthouse\W+true", text):
        warnings.append("bok_updates.directory is ignored, this node is no lighthouse")
    return None, warnings


def main():
    args = sys.argv[1:]
    if args[:1] == ["update"]:
        try:
            code = update(args[1:])
        except (Stop, OSError) as e:
            print(f"bok: {e}", file=sys.stderr)
            code = getattr(e, "code", 1)
        sys.stdout.flush()
        os._exit(code)
    if args[:1] == ["ctl"]:
        control(args[1:])
    if args[:1] == ["-config"] and len(args) == 2:
        try:
            with open(args[1]) as f:
                config = json.load(f)
        except (OSError, ValueError):
            config = {}
        if (config.get("lighthouse") or {}).get("am_lighthouse"):
            Lighthouse(args[1]).serve()
    if "-test" in args and "-config" in args:
        with open(args[args.index("-config") + 1]) as f:
            text = f.read()
        error, warnings = check_section(text)
        if error and "bok.x: unknown" not in (r := subprocess.run([REAL, *args], capture_output=True, text=True)).stderr:
            print(f"bok: {args[args.index('-config') + 1]}:{error}", file=sys.stderr)
            os._exit(1)
        for w in warnings:
            print(f'level=WARN msg="{w}" subsystem=bok', flush=True)
    os.execv(REAL, [REAL, *args])


if __name__ == "__main__":
    main()
