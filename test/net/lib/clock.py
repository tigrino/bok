"""Runs an unmodified program with a wrong wall clock.

    clock.py OFFSET_FILE PID_FILE PROGRAM [ARGUMENTS]

OFFSET_FILE holds one or two numbers: the seconds to add to the wall clock, and those to add
to CLOCK_BOOTTIME. Changing the first one while the program runs is a clock step. Changing
both by the same amount looks like a computer that slept: CLOCK_MONOTONIC, which stands still
during sleep, remains untouched in both cases.

Go reads the time through the vDSO, a library that the kernel maps into each process.
This launcher hides it from the program directly after exec, by changing one entry of
the auxiliary vector. The Go runtime then uses the system call clock_gettime, and a
seccomp filter hands the calls for the wall clock to this process, which answers them.
"""
import ctypes
import fcntl
import os
import platform
import select
import signal
import socket
import struct
import sys
import time

# clock_gettime, seccomp, the same on all architectures of that name
SYSCALLS = {"x86_64": (228, 317), "aarch64": (113, 277)}
PR_SET_PDEATHSIG, PR_SET_NO_NEW_PRIVS = 1, 38
PTRACE_TRACEME, PTRACE_DETACH = 0, 17
AT_IGNORE, AT_SYSINFO_EHDR = 1, 33
REALTIME, BOOTTIME = 0, 7
NOTIFY, ALLOW = 0x7FC00000, 0x7FFF0000
NOTIF_RECV = 3 << 30 | 80 << 16 | 0x21 << 8 | 0
NOTIF_SEND = 3 << 30 | 24 << 16 | 0x21 << 8 | 1

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long


def supported():
    return platform.machine() in SYSCALLS


def die(what):
    raise OSError(ctypes.get_errno(), what)


def install_filter():
    """Returns a descriptor that reports each clock_gettime for the two clocks."""
    ld, jeq, ret = 0x20, 0x15, 0x06
    return listen_to([(ld, 0, 0, 0), (jeq, 0, 4, SYSCALLS[platform.machine()][0]), (ld, 0, 0, 16),
                      (jeq, 1, 0, REALTIME), (jeq, 0, 1, BOOTTIME), (ret, 0, 0, NOTIFY), (ret, 0, 0, ALLOW)])


def listen_to(code):
    """Installs a seccomp program and returns the descriptor for its notifications."""
    seccomp = SYSCALLS[platform.machine()][1]
    raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *c) for c in code))
    prog = ctypes.create_string_buffer(struct.pack("HxxxxxxP", len(code), ctypes.addressof(raw)))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0):
        die("prctl")
    fd = libc.syscall(seccomp, 1, 8, prog)
    if fd < 0:
        die("seccomp")
    return fd


def hide_vdso(pid):
    with open(f"/proc/{pid}/stat") as f:
        sp = int(f.read().rsplit(")", 1)[1].split()[25])
    mem = os.open(f"/proc/{pid}/mem", os.O_RDWR)

    def word(at):
        return struct.unpack("Q", os.pread(mem, 8, at))[0]

    at = sp + 8 * (word(sp) + 2)  # behind the count, the arguments and their end mark
    while word(at):
        at += 8
    at += 8
    while (kind := word(at)) != 0:
        if kind == AT_SYSINFO_EHDR:
            os.pwrite(mem, struct.pack("Q", AT_IGNORE), at)
        at += 16
    return mem


def main():
    offsets = os.open(sys.argv[1], os.O_RDONLY)
    here, there = socket.socketpair()
    pid = os.fork()
    if pid == 0:
        try:
            libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
            if libc.ptrace(PTRACE_TRACEME, 0, None, None):
                die("ptrace")
            socket.send_fds(there, [b"x"], [install_filter()])
            os.execvp(sys.argv[3], sys.argv[3:])
        except OSError as e:
            print(f"clock.py: {e}", file=sys.stderr, flush=True)
        os._exit(127)
    there.close()
    received = socket.recv_fds(here, 1, 1)[1]
    _, status = os.waitpid(pid, 0)
    if not received or not os.WIFSTOPPED(status):
        sys.exit("clock.py: the program did not start")
    mem = hide_vdso(pid)
    libc.ptrace(PTRACE_DETACH, pid, None, None)
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda n, _: os.kill(pid, n))
    with open(sys.argv[2] + ".new", "w") as f:
        f.write(str(pid))
    os.rename(sys.argv[2] + ".new", sys.argv[2])

    listener = received[0]
    poll = select.poll()
    poll.register(listener, select.POLLIN)
    while True:
        events = poll.poll()
        if events and events[0][1] & select.POLLIN:
            note = bytearray(80)
            try:
                fcntl.ioctl(listener, NOTIF_RECV, note)
                clock, target = struct.unpack_from("QQ", note, 32)
                offset = [*os.pread(offsets, 64, 0).split(), b"0", b"0"][clock & 0xFFFFFFFF == BOOTTIME]
                now = time.clock_gettime_ns(clock & 0xFFFFFFFF) + int(float(offset) * 1e9)
                os.pwrite(mem, struct.pack("qq", now // 10**9, now % 10**9), target)
                fcntl.ioctl(listener, NOTIF_SEND, bytearray(note[:8] + bytes(16)))
            except OSError:
                pass  # the calling thread is gone
        elif events and events[0][1] & (select.POLLHUP | select.POLLERR):
            break
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    os._exit(code if code >= 0 else 128 - code)


if __name__ == "__main__":
    main()
