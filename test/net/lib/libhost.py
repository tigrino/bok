"""A foreign process that loads libbok.so, as the app does, and obeys commands.

    libhost.py LIBRARY SOCKET_DESCRIPTOR

Commands and answers are JSON objects, one per line. Each command runs on a thread of its own,
so a call that waits does not delay others. The process does nothing by itself: what the tests
observe comes from the library or from a command.
"""
import ctypes
import fcntl
import json
import os
import select
import signal
import socket
import struct
import sys
import threading
import time

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 1, 0x1000

# Name, returns a text, arguments. T is a text, I an integer.
FUNCTIONS = {
    "bok_version": (True, ""), "bok_check": (True, "TTT"), "bok_start": (True, "TTTII"), "bok_wait": (True, ""),
    "bok_stop": (False, ""), "bok_rebind": (False, ""), "bok_reload": (True, "TTT"), "bok_status": (True, ""),
    "bok_generate_network_key": (True, ""), "bok_generate_node_keys": (True, ""),
    "bok_enroll_request": (True, "TT"), "bok_enroll_open": (True, "TTT"), "bok_invite_open": (True, "TITT"),
    "bok_start_names": (True, "TTTTIII"), "bok_names": (True, "TTT"),
    "bok_update_begin": (True, "TTITT"), "bok_update_wait": (True, ""),
}


class Host:
    def __init__(self, path, channel):
        self.path, self.channel = path, channel
        self.lib = None
        self.lock = threading.Lock()
        self.signals = []

    def answer(self, number, **values):
        with self.lock:
            self.channel.sendall((json.dumps({"id": number, **values}) + "\n").encode())

    def load(self):
        # A normal C program has the default action, Python ignores the signal.
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        self.lib = ctypes.CDLL(self.path)
        for name, (text, args) in FUNCTIONS.items():
            f = getattr(self.lib, name, None)
            if f is None and name.startswith(("bok_enroll_", "bok_invite_", "bok_start_names", "bok_names", "bok_update_")):
                continue  # a library without enrolment, invitations, names or updates, sections 12.3, 15.11 and 17.11
            f.restype = ctypes.c_void_p if text else None
            f.argtypes = [ctypes.c_char_p if a == "T" else ctypes.c_int for a in args]
        self.lib.bok_free.restype, self.lib.bok_free.argtypes = None, [ctypes.c_void_p]
        self.lib.bok_free(None)

    def call(self, function, args=()):
        args = [a.encode("utf-8", "surrogateescape") if isinstance(a, str) else a for a in args]
        p = getattr(self.lib, function)(*args)
        if not FUNCTIONS[function][0] or p is None:
            return None
        text = ctypes.string_at(p).decode()  # fails if it is not UTF-8
        self.lib.bok_free(p)
        return text

    def many(self, function, args, times, threads):
        """Calls a function often from several threads. Returns the different results."""
        results, slowest, errors = set(), [0.0], []

        def work():
            for _ in range(times):
                start = time.monotonic()
                try:
                    results.add(self.call(function, args))
                except Exception as e:
                    errors.append(repr(e))
                slowest[0] = max(slowest[0], time.monotonic() - start)
        pool = [threading.Thread(target=work) for _ in range(threads)]
        [t.start() for t in pool]
        [t.join() for t in pool]
        return {"results": list(results), "slowest": slowest[0], "errors": errors}

    def start_and_stop(self, args, delay):
        """bok_stop from another thread, a given time after bok_start was called."""
        result = []
        begun = threading.Event()

        def start():
            begun.set()
            result.append(self.call("bok_start", args))
        t = threading.Thread(target=start)
        t.start()
        begun.wait()
        end = time.perf_counter() + delay
        while time.perf_counter() < end:
            pass
        before = time.monotonic()
        self.lib.bok_stop()
        took = time.monotonic() - before
        t.join()
        # A stop that came before the start had begun finds no node.
        early = json.loads(self.call("bok_status"))["state"] != "stopped"
        if early:
            self.lib.bok_stop()
        return {"start": result[0], "took": took, "early": early}

    def wait_and_restart(self, args, waiting, starting):
        """Many threads wait for the end of the node, while others try to start the next one
        without a pause. That start fails, but it clears the stored result. Returns what the
        waiting threads got."""
        results, begun = [], threading.Barrier(waiting + 1)

        def wait():
            begun.wait()
            results.append(self.call("bok_wait"))

        def start():
            while self.call("bok_start", [*args, os.open("/dev/null", os.O_RDWR), -1]) == "a node is already running":
                pass
        waiters = [threading.Thread(target=wait) for _ in range(waiting)]
        [t.start() for t in waiters]
        begun.wait()
        time.sleep(0.2)
        starters = [threading.Thread(target=start) for _ in range(starting)]
        [t.start() for t in starters]
        [t.join() for t in waiters + starters]
        return results

    def stop_and_occupy(self, folder, count):
        """Stops the node and opens files at once, which get the numbers that became free."""
        self.lib.bok_stop()
        self.occupy_all(folder, count)

    def tun(self, name, blocking):
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC | (0 if blocking else os.O_NONBLOCK))
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
        return self.lift(fd)

    def lift(self, fd):
        """Moves a descriptor to a high number. The library's own ones get low numbers, so that
        nothing but the library's mistakes can touch this number after it was closed."""
        high = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 200)
        os.close(fd)
        return high

    def open(self, path, flags):
        return os.open(path, flags | os.O_CLOEXEC, 0o600)

    def pipe(self):
        return list(os.pipe())

    def socketpair(self):
        a, b = socket.socketpair()
        return [a.detach(), b.detach()]

    def app_socket(self, path):
        """One end of a connection for packets, whose other end is in the process that listens at path."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.connect(path)
        return self.lift(s.detach())

    def close(self, fd):
        os.close(fd)

    def blocking(self, fd):
        return os.get_blocking(fd)

    def valid(self, fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False

    def occupy(self, fd, path):
        """Opens a new file under a number that must be free. Returns its identity."""
        new = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        if new != fd:
            fcntl.fcntl(new, fcntl.F_DUPFD, fd)
            os.close(new)
        return self.identity(fd)

    def occupy_all(self, folder, count):
        """Opens many new files, so that every low number is in use."""
        self.files = [os.open(f"{folder}/{i}", os.O_RDWR | os.O_CREAT, 0o600) for i in range(count)]

    def release_all(self):
        """Closes them. Returns the size of each file that is no longer empty."""
        sizes = [os.fstat(f).st_size for f in self.files]
        for f in self.files:
            os.close(f)
        return [s for s in sizes if s]

    def identity(self, fd):
        try:
            s = os.fstat(fd)
            return [s.st_dev, s.st_ino]
        except OSError:
            return None

    def resources(self):
        with open("/proc/self/status") as f:
            status = dict(x.split(":", 1) for x in f.read().splitlines())
        # The directory listing itself needs one descriptor.
        return {"descriptors": len(os.listdir("/proc/self/fd")) - 1, "threads": int(status["Threads"]),
                "memory": int(status["VmRSS"].split()[0]) / 1024}

    def read(self, fd):
        """Everything that is in a pipe now."""
        data = b""
        while select.select([fd], [], [], 0.2)[0] and (part := os.read(fd, 1 << 16)):
            data += part
        return data.decode(errors="replace")

    def handle(self, number):
        signal.signal(number, lambda n, _: self.signals.append(n))

    def handled(self):
        return self.signals

    def exit(self):
        os._exit(0)

    def run(self):
        buffer = b""
        while data := self.channel.recv(1 << 20):
            buffer += data
            *lines, buffer = buffer.split(b"\n")
            for line in lines:
                c = json.loads(line)
                if c["op"] in ("handle", "load"):  # signals need the main thread
                    self.execute(c)
                else:
                    threading.Thread(target=self.execute, args=(c,), daemon=True).start()
        os._exit(0)

    def execute(self, c):
        start = time.monotonic()
        try:
            value = getattr(self, c["op"])(*c["args"])
            self.answer(c["id"], value=value, seconds=time.monotonic() - start)
        except Exception as e:
            self.answer(c["id"], error=repr(e))


if __name__ == "__main__":
    Host(sys.argv[1], socket.socket(fileno=int(sys.argv[2]))).run()
