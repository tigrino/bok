"""Moves data over TCP, in a process of its own.

    transfer.py serve PORT                     receives until the peer closes, forever
    transfer.py send ADDRESS PORT SECONDS      prints the rate in Mbit/s
    transfer.py file ADDRESS PORT BYTES        sends checked data, prints "ok" if it arrived whole
"""
import hashlib
import os
import socket
import struct
import sys
import threading
import time


def receive(conn):
    head = conn.recv(8, socket.MSG_WAITALL)
    left = struct.unpack("!Q", head)[0] if len(head) == 8 else 0
    if not left:  # a speed test, the content does not matter
        buffer = bytearray(1 << 20)
        while conn.recv_into(buffer):
            pass
        return
    digest = hashlib.sha256()
    while left:
        data = conn.recv(min(left, 1 << 20))
        if not data:
            return
        digest.update(data)
        left -= len(data)
    conn.sendall(digest.digest())
    conn.close()


def main():
    mode = sys.argv[1]
    if mode == "serve":
        s = socket.create_server(("", int(sys.argv[2])))
        while True:
            threading.Thread(target=receive, args=(s.accept()[0],), daemon=True).start()
    s = socket.create_connection((sys.argv[2], int(sys.argv[3])), 10)
    s.settimeout(60)
    if mode == "send":
        s.sendall(bytes(8))
        block, sent, start = os.urandom(1 << 20), 0, time.monotonic()
        while (spent := time.monotonic() - start) < float(sys.argv[4]):
            sent += s.send(block)
        print(round(sent * 8 / spent / 1e6))
        return
    data = os.urandom(int(sys.argv[4]))
    s.sendall(struct.pack("!Q", len(data)) + data)
    print("ok" if s.recv(32, socket.MSG_WAITALL) == hashlib.sha256(data).digest() else "damaged")


main()
