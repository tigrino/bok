# How nodes find each other

This document describes which nodes reach each other, on which way, and what happens behind home
routers, on the move and without the Internet. Most of it is the behaviour of Nebula 1.12.0, which
Bok does not change.

The examples use a network 10.20.30.0/24 with two lighthouses on the Internet, 10.20.30.1 at
203.0.113.10 and 10.20.30.2 at 198.51.100.20, and a home LAN 192.168.17.0/24. The configurations
show only the relevant part.

The behaviour was tested with real nodes in isolated networks with simulated routers, not with
real routers and lines. The times and amounts of data come from there and are only a guide. The
amounts count what the device sends. The tests in the group `topology` check for each version who
finds whom, the lighthouse for a LAN, fixed addresses, the LAN without the Internet, and the
names, see [test/README.md](../test/README.md). The rest was measured once with version 1.1.0 or
1.2.0. "Networks that filter UDP" was not tested there.

## The rule

1. An ordinary node registers with every lighthouse in its `lighthouse.hosts`, every 10 seconds.
   It reports its own addresses and the relays in its `relay.relays`. The lighthouse also sees the
   address from which the packets come, usually that of the router.
2. A node that wants to reach another one asks all its lighthouses, unless it is already
   connected.
3. **So X finds Y if Y registers with at least one lighthouse that X asks.** The lists of two
   nodes can differ apart from that.

Lighthouses are an exception in both directions:

- **A lighthouse does not register anywhere and asks nobody.** `lighthouse.hosts` and
  `relay.relays` in its configuration do not change that. It reaches the nodes that register with
  it, and those in its `static_host_map`.
- **A node never asks for a lighthouse that is in its own list.** It uses only the addresses in
  `static_host_map`. If none of them can be reached, it does not reach the lighthouse, not even
  through a relay.

Therefore a lighthouse needs an address that all nodes in whose lists it stands can reach. This is
usually a computer with a fixed public address.

## The way of the packets

- **Direct.** Both nodes learn the addresses of the other one from the lighthouse and send packets
  to them. This opens most home routers from inside (hole punching, `punchy.punch: true`) and
  takes about a second.
- **Through a relay,** if the direct way does not work, or takes longer. The node that is to be
  reached names its relays in `relay.relays`. The relay has `relay.am_relay: true`, both nodes
  must reach it, and it cannot use a relay itself. The lighthouses are often relays as well. A
  relay can read nothing.
- **A connection that began through a relay can stay there,** even if a direct way exists. Nebula
  tries the direct way again only after 1000 packets. This costs a little time and the data volume
  of the relay.
- **Symmetric NAT** gives each destination another port, for example in some mobile and company
  networks. Hole punching often fails there, so relays are necessary.

## Several lighthouses

Use at least two in different places. All nodes that should find each other list both. Lighthouses
do not exchange anything, and need nothing in their configuration about each other. If one
administrator wants to reach the other lighthouse from the first one, it needs an entry in
`static_host_map`.

If a lighthouse fails, existing connections stay. Connections through a relay on the same computer
pause for about 20 seconds and are then built up again through another relay, if the node has
named one.

**Restart one lighthouse at a time.** It forgets the addresses of all nodes when it restarts. Most
nodes report again soon, but a sleeping phone can take some minutes. In the meantime the others find
it through the second lighthouse, so wait a while before you restart that one.

## Addresses of the nodes

- **`static_host_map` is needed for each lighthouse.** Use addresses. Host names cause DNS queries
  that are not disguised, and do not work without the Internet.
- **It can contain ordinary nodes as well.** The node then tries these addresses at once, and asks
  the lighthouses in addition. See "A LAN without the Internet".
- **A lighthouse does not hand out its `static_host_map`.** It tells others only what a node has
  reported itself, and the address from which it was contacted.
- **`bok.public_addrs`** lists all addresses at which others reach a node. A node that uses
  another one cannot connect. On a node behind NAT, leave it out. If the router forwards a port to
  it, list both the public and the private address.

## A lighthouse at home

A lighthouse behind a home router is found only in its own LAN. Do not turn a computer into a
lighthouse if others should reach it from outside: it does not register any more, and gets no
relay.

Workarounds do not help much. With `lighthouse.hosts` in its configuration, a lighthouse behind
NAT was reached only while it kept a connection to the other lighthouses itself, and not at all
behind a symmetric NAT. With a port forward in the router and the public address in the
`static_host_map` of the others, it is reached from everywhere. Then `bok.public_addrs` must be
missing or contain both the public and the private address. With the private one alone, nobody
outside can connect.

If a LAN needs a lighthouse of its own, start **a second process** on one of its computers:

| | Ordinary node | Lighthouse for the LAN |
|---|---|---|
| Certificate, VPN address, UDP port | its own | its own |
| Lighthouses in its list | the public ones and that of the LAN | none |
| Tun device | yes | none |

```yaml
# /etc/bok/lan.yml, the lighthouse for the LAN
pki:
  ca: /etc/bok/ca.crt
  cert: /etc/bok/lan.crt
  key: /etc/bok/lan.key
lighthouse:
  am_lighthouse: true
listen:
  port: 23818
tun:
  disabled: true
local_api:
  control:
    socket: /run/bok-lan/ctl.sock
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{proto: icmp, host: any}]
bok:
  key_file: /etc/bok/keys
  public_addrs: ["192.168.17.10"]
```

```yaml
# in the configuration of each node that never leaves the LAN
static_host_map:
  "10.20.30.1": ["203.0.113.10:23817"]
  "10.20.30.2": ["198.51.100.20:23817"]
  "10.20.30.5": ["192.168.17.10:23818"]
lighthouse:
  hosts: ["10.20.30.1", "10.20.30.2", "10.20.30.5"]
```

A copy of the service with other names starts it:

```
sed -e 's/^Description=.*/Description=Bok lighthouse for the LAN/' \
    -e 's#/etc/bok/config.yml#/etc/bok/lan.yml#' \
    -e 's/^RuntimeDirectory=.*/RuntimeDirectory=bok-lan/' \
    -e 's/^StateDirectory=.*/StateDirectory=bok-lan/' \
    /usr/lib/systemd/system/bok.service | sudo tee /etc/systemd/system/bok-lan.service
sudo sh -c 'chown root:bok /etc/bok/lan.* && chmod 640 /etc/bok/lan.*'
sudo systemctl daemon-reload
sudo systemctl enable --now bok-lan
```

The computer needs a fixed private address, and its firewall must let in UDP to port 23818 from
the LAN.

The package does not know this service. Restart it after an update, repeat the `sed` command if
the unit of the package has changed, and disable and delete it before you remove the package.

**Only nodes that stay in the LAN should list such a lighthouse.** Elsewhere, a node tries to
reach it without end. That was about 60 packets per minute and 50 MB per day in the test, against
7 MB for two lighthouses that answer. A phone notices that in battery and data volume.

## A LAN without the Internet

If the connection of the house fails, but the router still connects the LAN:

| Situation | Result |
|---|---|
| connection between two nodes in the LAN, directly | continues |
| connection through a relay on the Internet | breaks |
| new connection, all lighthouses are on the Internet | not possible |
| new connection with a lighthouse in the LAN | at once |
| new connection from a node that has the address of the other one in `static_host_map` | at once |
| the other direction, if only one of them has the entry | not possible before the first one has connected |

Lighthouses that cannot be reached cause no delay.

For a few computers, `static_host_map` is simpler than a lighthouse of their own:

```yaml
# in the configuration of 10.20.30.21, a server at home
static_host_map:
  "10.20.30.1": ["203.0.113.10:23817"]
  "10.20.30.2": ["198.51.100.20:23817"]
  "10.20.30.22": ["192.168.17.22:23822"]   # another server at home, not in lighthouse.hosts
lighthouse:
  hosts: ["10.20.30.1", "10.20.30.2"]
listen:
  port: 23821
```

Both servers need such an entry for the other one, a fixed private address, a fixed `listen.port`,
and a firewall that lets this port in. If one of them is taken elsewhere, they find each other
through the lighthouses.

**Clocks.** The clocks of all nodes must agree within two minutes. A computer without a battery
for its clock, for example many small boards, has the wrong time after a power cut and cannot
connect until it gets the time. Without the Internet, a computer in the LAN has to serve it.

## Notebooks and phones

A device that is sometimes at home and sometimes elsewhere lists only the public lighthouses. To
reach servers at home also without the Internet, it gets their private addresses in
`static_host_map`, as shown above:

- At home it connects at once, elsewhere through the lighthouses as usual. The unreachable address
  causes no delay.
- **The device has to open the connection.** Without the Internet, a server reaches it only
  afterwards, as long as the connection exists. After a restart of the server, the device has to
  send something first.
- **List only servers that are always switched on.** Elsewhere, if a program tries to reach a
  server that is off, the device sends about ten times as much as without the entry. With one
  attempt every 10 seconds that was about 265 MB per day. The reason: it does not forget the
  addresses of a peer in `static_host_map`, and tries all of them and the relays again and again.
- Nothing is sent to the private address while nobody uses the server.

**Moving with an open connection.** Bok changes the way by itself. Since version 1.4.0, a connection
that no longer works pauses for about one second, on phones as soon as Android reports the new
network, and on computers with Linux. Only the device that moves needs this version. With older
versions, and on other systems, the pause is about 20 seconds.

- Coming home with a connection through a relay, there is no pause, and it changes to the LAN at
  once. Older versions stay at the relay for about 1000 packets.
- A connection that still works is not interrupted.
- A connection that nobody uses at that moment changes when it is used again.
- After a longer time without any network, a new connection can take up to 7 seconds.
- Computers with Linux notice changes themselves. `watch_network: false` in the section `bok` turns
  this off, see bok-config(5). Lighthouses never do it.

**Phones without the Internet.** On a Wi-Fi without the Internet, Android uses mobile data as its
default network if it is switched on, and the app follows. It then reaches no server at home. With
mobile data switched off it does. This was measured in an emulator with Android 15, real phones
can differ. Telling Android to stay in the Wi-Fi should help as well.

**Settings of a phone** come with the invitation or the enrolment. From `static_host_map`, `bok
invite -settings` takes only the lighthouses and relays into the template. Add other entries by
hand. **It copies the list of lighthouses of the node on which it runs.** Run it on a node that
lists only the public ones, or remove the lighthouse of the LAN from the template. Later changes
need an [update](../README.md#updating-phones-automatically), a new invitation or a reply for the same
device.

## The same private addresses in different places

Many routers use the same range, such as 192.168.1.0/24. Then a private address from home can
belong to somebody else elsewhere:

- **Another device** at this address receives packets that look random. It sees that somebody
  sends them, but not what they contain.
- **Another node of the same network** answers with its own certificate. Nebula recognises that,
  and blocks this address for the peer that was meant. The block ends when the peer was reached in
  another way and the lighthouse has sent its addresses again. If that did not happen, and the
  Internet fails at home, only a restart of Bok helps, a reload does not. For a lighthouse in the
  own list, the block always lasts until a restart, because nobody else sends its address.

If you can choose, use a different range in each LAN.

## Networks that filter UDP

Bok hides what the packets are, but not that they are there, nor where they go. There are two kinds
of filters that Bok cannot recognise by itself.

**A filter admits a foreign address only after the node behind it has sent something to it.** The
node behind this filter reaches others, but the first packets of a node at home do not arrive, and
the connection stays at the relay. That works. For the direct way, add this on the node **behind
the filter** and reload:

```yaml
counters:
  requery_every_packets: 10   # default 5000
  try_promote: 10             # default 1000
```

It then asks the lighthouse for the address of its peer after 10 packets and sends a test there
after 10 more. A connection with a packet now and then can stay at the relay.

**A filter cuts each connection to certain networks after a few packets.** In Russia, a flow to
foreign data centres on a list of the filter ends after 25 packets, for
[TCP and UDP](https://github.com/net4people/bbs/issues/490), whatever it contains. The signs:

- the tunnel comes up, works for some seconds and does not return, while a ping without the VPN
  works
- `bok ctl print-tunnel` can still show a direct address for a while

The remedy is a way around these networks:

- Choose lighthouses and relays at providers that each such line reaches, at least two different
  ones, because the list can change. Test a provider before: send 100 UDP packets with one second
  between them from one source port, and count with `tcpdump` how many arrive.
- On the node behind the filter, name only these lighthouses and relays.
- Exclude the networks that are cut. The node then reaches its peers there through a relay. Without
  this, each new connection tries the direct way first, and can be cut again:

```yaml
lighthouse:
  remote_allow_list:
    "0.0.0.0/0": true
    "198.51.100.0/24": false    # a network that is cut
```

- After the reload, close old tunnels with `bok ctl close-tunnel ADDRESS`. If a peer there still
  shows a direct address for this node, exclude the public address of this node on the peer as well.
- A lighthouse in such a network cannot be used from there, not even through a relay.

## Names of hosts on phones

A phone keeps the list of names of each lighthouse and uses all of them together. While a
lighthouse cannot be reached, its last list stays, also after a restart if the app has stored it.
A lighthouse knows only nodes that have connected with it. See "Names of hosts" in
[README.md](../README.md#names-of-hosts).
