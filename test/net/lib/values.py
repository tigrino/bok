"""The table of DESIGN 5.9: values that would end a node, and the nearest ones that must work.

Each row: option, text of the error, refused values, accepted values.
"""


def conntrack(tcp, udp, default):
    return {"tcp_timeout": tcp, "udp_timeout": udp, "default_timeout": default}


ROWS = [
    ("counters.try_promote", "must not be 0", (0, "0"), (1, 1000, "text")),
    ("counters.requery_every_packets", "must not be 0", (0, "0"), (1, 5000, "text")),
    ("lighthouse.interval", "must be between 0 and 9223372036", (-1, 9223372037), (0, 1, 60, 9223372036)),
    ("handshakes.try_interval", "must be greater than 0 and at most 1h", ("0s", "-1s", "1h0m1s", "24h"), ("1ms", "100ms", "1h", "text")),
    ("handshakes.retries", "must be between 0 and 1000", (-1, 1001, 2**31), (0, 1, 10, 1000)),
    ("handshakes.trigger_buffer", "must be between 0 and 1048576", (-1, 1048577, 2**40), (0, 64, 1048576)),
    ("handshakes.query_buffer", "must not be above 1048576", (1048577, 2**32 - 1), (64, 1048576, 2**32)),  # 2^32 does not fit, Nebula takes its default
    ("timers.connection_alive_interval", "must be between 1 and 604800", (0, -1, 604801), (1, 5, 604800)),
    ("timers.pending_deletion_interval", "must be between 1 and 604800", (0, -1, 604801), (1, 10, 604800)),
    ("firewall.conntrack", "the longest timeout must not be more than 1000000 times the shortest",
     (conntrack("1000001s", "1s", "1s"), {"udp_timeout": "1us"}, {"tcp_timeout": "100000h", "udp_timeout": "1s"}),
     (conntrack("1000000s", "1s", "1s"), {"tcp_timeout": "24h"}, conntrack("12m", "3m", "10m"))),
    ("firewall.conntrack.routine_cache_timeout", "must not be negative", ("-1s",), ("0s", "1s")),
    ("listen.batch", "must not be above 1024", (1025, 2**31), (1, 64, 1024)),
]
# Only if static_host_map contains a name.
CADENCE = ("static_map.cadence", "must be greater than 0", ("0s", "-30s"), ("30s", "1h"))
# Only with a disabled tun device.
TX_QUEUE = ("tun.tx_queue", "must be between 0 and 1048576", (-1, 1048577), (0, 500, 1048576))
# Only in the program, the library uses one routine whatever the configuration says.
ROUTINES = [(name, "must not be above 256", (257, 2**31), (1, 4, 256)) for name in ("routines", "tun.routines", "listen.routines")]

# The rows of the table that contain two options. A reload logs one line for each row.
SHARED_ROWS = 2

# Values that Nebula ended with quickly and without a peer, for the comparison with plain Nebula.
FATAL = [("lighthouse.interval", -1), ("handshakes.trigger_buffer", -1), ("handshakes.try_interval", "0s"),
         ("firewall.conntrack.routine_cache_timeout", "-1s"), ("timers.pending_deletion_interval", 0)]

# Stricter limits of the library (DESIGN 12.7), since a configuration can come from somebody else.
SECOND, MINUTE = "must be at least 1s", "must be between 0 and 1m"
LIBRARY_ROWS = [
    ("handshakes.try_interval", "must be at least 100ms", ("99ms", "1ns"), ("100ms", "1h")),
    ("handshakes.retries", "must not be above 100", (101, 1000), (0, 10, 100)),
    ("firewall.conntrack.routine_cache_timeout", "must be 0 or at least 100ms", ("99ms", "1ns"), ("0s", "100ms")),
    ("firewall.conntrack.tcp_timeout", SECOND, ("999ms",), ("1s", "24h")),
    ("firewall.conntrack.udp_timeout", SECOND, ("999ms",), ("1s", "24h")),
    ("firewall.conntrack.default_timeout", SECOND, ("999ms",), ("1s", "24h")),
    ("timers.requery_wait_duration", SECOND, ("999ms", "0s", "-1s"), ("1s", "60s")),
    ("punchy.delay", MINUTE, ("-1ns", "61s", "24h"), ("0s", "1s", "1m")),
    ("punchy.respond_delay", MINUTE, ("-1ns", "61s", "24h"), ("0s", "5s", "1m")),
    ("counters.try_promote", "must be at least 10", (9, 1), (10, 1000)),
    ("counters.requery_every_packets", "must be at least 10", (9, 1), (10, 5000)),
]
# Accepted values of the first table that the library refuses nevertheless.
REFUSED_BY_LIBRARY = {"handshakes.try_interval": ("1ms",), "handshakes.retries": (1000,), "counters.try_promote": (1,), "counters.requery_every_packets": (1,)}
