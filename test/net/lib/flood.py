"""Sends many datagrams as fast as possible, in a process of its own.

    flood.py random ADDRESS PORT SECONDS
    flood.py header ADDRESS PORT SECONDS            plain Nebula packets
    flood.py sealed ADDRESS PORT COUNT RATE         valid sealed packets, key text on stdin

Prints the number of datagrams sent.
"""
import os
import socket
import sys
import time

import wire


def main():
    mode, addr, port, amount = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((addr, port))
    sent, start = 0, time.monotonic()
    if mode == "sealed":
        key, rate = wire.Key(wire.parse_key(sys.stdin.readline().strip())), float(sys.argv[5])
        packet, dest = wire.header(15), wire.dest_hash(addr, port)
        while sent < amount:
            s.send(key.seal(packet, dest, time.time()))
            sent += 1
            if sent % 100 == 0:
                time.sleep(max(0, start + sent / rate - time.monotonic()))
    else:
        pool = [os.urandom(size) for size in range(20, 1400, 7)]
        if mode == "header":
            pool = [wire.header(k % 7, k, 1) + p for k, p in enumerate(pool)]
        while time.monotonic() - start < amount:
            for p in pool:
                try:
                    s.send(p)
                    sent += 1
                except OSError:
                    pass
    print(sent)


main()
