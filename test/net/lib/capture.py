"""Records every UDP datagram that enters the lab's switch, exactly once."""
import ctypes
import socket
import struct
import threading
import time
from dataclasses import dataclass

SOL_PACKET, PACKET_STATISTICS, PACKET_VNET_HDR = 263, 6, 15
SO_ATTACH_FILTER = 26
PACKET_OUTGOING = 4
GSO_UDP_L4 = 5
ANCILLARY_PKTTYPE = 0xFFFFF004  # SKF_AD_OFF + SKF_AD_PKTTYPE


@dataclass
class Datagram:
    time: float
    src: str
    sport: int
    dst: str
    dport: int
    data: bytes
    fragments: int = 1
    port: str = ""      # of the switch, with the v


class Capture:
    """The switch ports are named v<node>. A frame is taken where it enters the switch.

    The virtual network header tells about segmentation offload. The kernel then hands
    over several datagrams as one, and they are split again here.
    """

    def __init__(self):
        self.packets = []
        self.dropped = 0
        self.segmented = 0  # frames that held several datagrams
        self._partial = {}
        self._sock = s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        code = [(0x20, 0, 0, ANCILLARY_PKTTYPE), (0x15, 0, 1, PACKET_OUTGOING),
                (0x06, 0, 0, 0), (0x06, 0, 0, 0x40000)]
        raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *c) for c in code))
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                     struct.pack("HxxxxxxP", len(code), ctypes.addressof(raw)))
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 26)
        s.settimeout(0.2)
        self._on = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while self._on:
            try:
                frame, addr = self._sock.recvfrom(1 << 17)
            except TimeoutError:
                continue
            except OSError:
                return
            if addr[0][0] == "v":
                self._frame(time.time(), frame, addr[0])

    def _frame(self, now, f, port=""):
        gso_type, gso_size = f[1], struct.unpack_from("H", f, 4)[0]
        f = f[10:]
        kind, ip = f[12:14], f[14:]
        if kind == b"\x08\x00":
            size = (ip[0] & 15) * 4
            proto, frag = ip[9], struct.unpack_from("!H", ip, 6)[0]
            offset, more = (frag & 0x1FFF) * 8, frag & 0x2000
            family, src, dst, ident = socket.AF_INET, ip[12:16], ip[16:20], ip[4:6]
            body = ip[size:struct.unpack_from("!H", ip, 2)[0] or None]
        elif kind == b"\x86\xdd":
            proto, offset, more, ident = ip[6], 0, 0, b""
            family, src, dst = socket.AF_INET6, ip[8:24], ip[24:40]
            body = ip[40:40 + struct.unpack_from("!H", ip, 4)[0] or None]
            if proto == 44:
                proto, _, frag, ident = struct.unpack_from("!BBH4s", body)
                offset, more, body = frag & 0xFFF8, frag & 1, body[8:]
        else:
            return
        if proto != 17:
            return
        pieces = 1
        if offset or more:
            parts = self._partial.setdefault((src, dst, ident), {})
            parts[offset] = body
            if not more:
                parts["end"] = offset + len(body)
            have = sum(len(v) for k, v in parts.items() if k != "end")
            if have != parts.get("end"):
                return
            pieces = len(parts) - 1
            body = b"".join(parts[k] for k in sorted(k for k in parts if k != "end"))
            del self._partial[(src, dst, ident)]
        sport, dport, length = struct.unpack_from("!HHH", body)
        data = bytes(body[8:length if length >= 8 else None])
        src, dst = socket.inet_ntop(family, src), socket.inet_ntop(family, dst)
        step = gso_size if gso_type & 0x7F == GSO_UDP_L4 and gso_size else max(len(data), 1)
        self.segmented += len(data) > step
        for i in range(0, max(len(data), 1), step):
            self.packets.append(Datagram(now, src, sport, dst, dport, data[i:i + step], pieces, port))

    def stop(self):
        if self._on:
            time.sleep(0.3)
            self._on = False
            self._thread.join()
            self.dropped = struct.unpack("II", self._sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]
            self._sock.close()

    def select(self, src=None, dst=None, since=0.0, until=1e18):
        """Datagrams between addresses. src and dst are one address or several."""
        def match(want, have):
            return want is None or have == want or (not isinstance(want, str) and have in want)
        return [p for p in list(self.packets)
                if match(src, p.src) and match(dst, p.dst) and since <= p.time <= until]
