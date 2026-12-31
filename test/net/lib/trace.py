"""Runs a program and records some of its system calls.

    trace.py OUTPUT CONTROL PROGRAM [ARGUMENTS]

OUTPUT receives one JSON object per call: time, thread, name, first three arguments, and the
path where there is one. CONTROL may contain a JSON object with a delay in seconds per name,
or per name and first argument, or for bind per address family, such as {"listen": 1,
"close 7": 0.5, "bind family 2": 1}. The call then waits that
long before it happens, which makes short states of a program long enough to be tested. A list
under "refuse" names calls that fail with "operation not permitted" instead.

The kernel reports the calls through a seccomp filter and continues them unchanged, so
neither ptrace nor special rights are needed.
"""
import ctypes
import errno
import fcntl
import json
import os
import platform
import select
import signal
import socket
import struct
import sys
import threading
import time

import clock

NAMES = {
    "x86_64": {2: "open", 257: "openat", 437: "openat2", 85: "creat", 3: "close", 436: "close_range",
               41: "socket", 49: "bind", 50: "listen", 42: "connect", 32: "dup", 33: "dup2", 292: "dup3",
               56: "clone", 57: "fork", 59: "execve", 82: "rename", 87: "unlink", 263: "unlinkat", 83: "mkdir", 258: "mkdirat",
               74: "fsync", 75: "fdatasync", 264: "renameat", 316: "renameat2"},
    "aarch64": {56: "openat", 437: "openat2", 57: "close", 436: "close_range", 198: "socket", 200: "bind",
                201: "listen", 203: "connect", 23: "dup", 24: "dup3", 221: "execve", 35: "unlinkat", 34: "mkdirat",
                82: "fsync", 83: "fdatasync", 38: "renameat", 276: "renameat2"},
}
PATHS = {"open": 0, "creat": 0, "openat": 1, "openat2": 1, "execve": 0, "unlink": 0, "unlinkat": 1, "mkdir": 0, "mkdirat": 1, "rename": 0, "renameat": 1, "renameat2": 1}
CONTINUE = 1


def install():
    names = NAMES[platform.machine()]
    code = [(0x20, 0, 0, 0)]
    for i, nr in enumerate(names):
        code.append((0x15, len(names) - i, 0, nr))
    code += [(0x06, 0, 0, clock.ALLOW), (0x06, 0, 0, clock.NOTIFY)]
    return clock.listen_to(code)


def read_text(pid, at, size=4096):
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        mem.seek(at)
        page = 4096 - at % 4096  # the next page may not exist
        data = mem.read(min(size, page))
        if b"\0" not in data:
            data += mem.read(size)
    return data.split(b"\0")[0].decode(errors="replace")


def main():
    output, control = open(sys.argv[1], "w", buffering=1), sys.argv[2]
    here, there = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        clock.libc.prctl(clock.PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        # sendmsg and exec are the only calls behind the filter, and exec is recorded.
        socket.send_fds(there, [b"x"], [install()])
        os.execvp(sys.argv[3], sys.argv[3:])
    there.close()
    listener = socket.recv_fds(here, 1, 1)[1][0]
    names = NAMES[platform.machine()]
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda n, _: os.kill(pid, n))
    answer = threading.Lock()

    def reply(ident, refuse=False):
        with answer:
            try:
                fcntl.ioctl(listener, clock.NOTIF_SEND, bytearray(struct.pack("QqiI", ident, 0, -errno.EPERM if refuse else 0,
                                                                              0 if refuse else CONTINUE)))
            except OSError:
                pass  # the calling thread is gone

    poll = select.poll()
    poll.register(listener, select.POLLIN)
    while True:
        events = poll.poll()[0][1]
        if not events & select.POLLIN:
            break
        note = bytearray(80)
        try:
            fcntl.ioctl(listener, clock.NOTIF_RECV, note)
        except OSError:
            continue
        ident, thread = struct.unpack_from("QI", note)
        name = names[struct.unpack_from("i", note, 16)[0]]
        args = [ctypes.c_int(a & 0xFFFFFFFF).value if name not in PATHS or i != PATHS[name] else a
                for i, a in enumerate(struct.unpack_from("3Q", note, 32))]
        entry = {"time": time.time(), "thread": thread, "name": name, "args": args}
        try:
            if name in PATHS:
                entry["path"] = read_text(thread, args[PATHS[name]])
            elif name in ("bind", "connect"):
                at = struct.unpack_from("Q", note, 40)[0]
                with open(f"/proc/{thread}/mem", "rb", buffering=0) as mem:
                    mem.seek(at)
                    entry["family"] = int.from_bytes(mem.read(2), "little")
        except OSError:
            pass
        output.write(json.dumps(entry) + "\n")
        try:
            with open(control) as f:
                delays = json.loads(f.read() or "{}")
        except (OSError, ValueError):
            delays = {}
        delay = delays.get(f"{name} {args[0]}") or delays.get(f"{name} family {entry.get('family')}") or delays.get(name, 0)
        if name in delays.get("refuse", ()):
            reply(ident, True)
        elif delay:
            threading.Timer(delay, reply, (ident,)).start()
        else:
            reply(ident)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os._exit(status if status >= 0 else 128 - status)


if __name__ == "__main__":
    main()
