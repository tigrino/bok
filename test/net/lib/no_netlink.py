"""Runs a program that gets no netlink sockets, as in a container or service with such a restriction.

    no_netlink.py PROGRAM [ARGUMENTS]
"""
import ctypes
import errno
import os
import platform
import struct
import sys

import clock

SOCKET = {"x86_64": 41, "aarch64": 198}[platform.machine()]
AF_NETLINK, SET_SECCOMP, MODE_FILTER, ERRNO = 16, 22, 2, 0x00050000

# A program for the kernel: the number of the call, its first argument, and the answer.
code = [(0x20, 0, 0, 0), (0x15, 0, 3, SOCKET), (0x20, 0, 0, 16), (0x15, 0, 1, AF_NETLINK),
        (0x06, 0, 0, ERRNO | errno.EAFNOSUPPORT), (0x06, 0, 0, clock.ALLOW)]
raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *c) for c in code))
prog = ctypes.create_string_buffer(struct.pack("HxxxxxxP", len(code), ctypes.addressof(raw)))
if clock.libc.prctl(clock.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) or clock.libc.prctl(SET_SECCOMP, MODE_FILTER, prog, 0, 0):
    clock.die("seccomp")
os.execvp(sys.argv[1], sys.argv[1:])
