# Bok

> **Experimental branch, not released and not for use.** It contains a faster reconnect after a
> change of the network that is not finished. Not all of its side effects are known. Use the branch
> `main` or a release. See [doc/EXPERIMENT.md](doc/EXPERIMENT.md).

<img src="doc/icon.svg" alt="Icon of Bok: a bright mesh in a dark cloud" width="128" align="right">

Bok is a mesh VPN that does not look like one. It is
[Nebula](https://github.com/slackhq/nebula) with a disguise: the packets that nodes
exchange look like random data, so that filters which search for known VPN protocols
find nothing to recognise.

The name comes from Bok globules, small and dense dark nebulae that block the light
behind them.

## Why

Nebula connects computers directly with each other, wherever they are, and encrypts
everything between them. Its encryption is good, but its packets are easy to spot: they
start with a fixed header, the first message carries a readable certificate, and some
packets always have the same tiny size. National firewalls and company networks that
filter VPN traffic can block Nebula at first sight.

Bok removes these marks. It does not replace or change Nebula's encryption.

## How it works

Bok sits between Nebula and the network socket. Nebula itself does not notice it.

```
   applications
        |
   Nebula          encryption, certificates, routing, firewall, relays
        |
   Bok             disguises outgoing packets, restores incoming ones
        |
   UDP socket
```

All nodes of a network share one **network key**. It is used only for the disguise.

- **Tunnel data** keeps its size. Only the header is encrypted, because the rest already
  looks random. In the lab this cost about 4% of the speed. If two nodes cannot reach
  each other directly, a third node can pass their packets on as a relay. Such packets
  are encrypted again completely, so that their content differs on both sides of the
  relay. This cost about 10%.
- **Everything else**, such as handshakes, keepalives and error messages, is encrypted
  as a whole and filled up to a random size.
- **Decoy packets** precede a new connection, so that it does not start with a
  predictable message.
- **Packets made without the key get no answer.** They are dropped silently. Copies of
  real packets are recognised by a timestamp and a list of packets already seen, with
  the exceptions named below.

If the network key leaks, others can recognise the traffic. They still cannot read
it, because Nebula's own keys are not affected.

## What it does not do

- It does not hide that two computers communicate, how much and when. Sizes of data
  packets and the timing remain visible.
- It does not help in networks that block all UDP or admit only known protocols. A
  carrier that runs over TCP and TLS may follow later.
- It does not hide where the packets go. Some filters cut every connection to certain data
  centres, whatever it contains. [doc/NETWORKS.md](doc/NETWORKS.md#networks-that-filter-udp)
  describes a way around them.
- Bok and plain Nebula nodes cannot talk to each other. All nodes of a network must run
  Bok.
- All nodes need clocks that agree within two minutes. After a node has started, a peer
  whose clock is behind has to wait for as long as its clock is behind.
- Somebody who can record the traffic between two nodes can find out whether another
  computer belongs to the same network, by sending a recorded connection request to it
  within two minutes. A Bok node of that network answers each recorded request once, which
  reveals it. This gives no access to the VPN or its data. A node with `public_addrs` in
  its configuration notices that the request was meant for another address and stays
  silent, so set this option on every node with a fixed public address. The
  [architecture document](doc/ARCHITECTURE.md) describes this and all other known gaps.
- Other traffic of a node is not disguised, for example Nebula's DNS server on a
  lighthouse. If `static_host_map` contains a host name, the node looks it up again and
  again through normal DNS, which reveals the name. Use addresses.

## Building

Bok is developed for Linux. It also compiles for Windows, macOS and FreeBSD, but has not
been run there.

You need Go 1.27.3 or newer, `make` and `patch`. Debian 13 has a suitable Go version
in backports.

```
git clone https://github.com/tigrino/bok.git
cd bok
make            # the program
make deb        # a Debian package, needs the packages in debian/control
make test       # unit tests
make test-net   # tests with real nodes in isolated networks, see test/README.md
make libbok     # the library for apps on Linux, needs a C compiler
make android NDK=/path/to/ndk   # the library for Android, needs the Android NDK
```

The library contains a complete node for use in an app. Its functions are described in
`cmd/libbok/bok.h`. We test it on Linux only. The
[Android app](https://github.com/tigrino/bok-android-client) uses it.

Nebula is not part of this repository. The build downloads a fixed version of it,
verifies it and applies a small patch, which lets Bok reach the network socket and send
messages of its own inside a tunnel. For this reason `go install` does not work.

## Installing

For those who do not want to build their own, there are Debian packages for amd64 and arm64 on
the [page of the releases](https://github.com/tigrino/bok/releases). They are built for Debian
13. Compare the file with `SHA256SUMS` there before you install it:

```
sudo apt install ./bok_VERSION_amd64.deb
```

It contains the programs `bok` and `bok-cert`, a systemd service and a system user. The
service does not start before you have configured it.

## Setting up a network

In this example, 10.20.30.1 and 10.20.30.2 are the addresses inside the VPN, and
203.0.113.10 is the lighthouse's address on the Internet. Choose a range for
your VPN that none of your local networks uses, and a port of your own instead of 23817. If
everybody took the one from this example, the port would give Bok away.

Create the certificates and the network key once, on a computer you trust:

```
bok-cert ca -name "example-net"
bok-cert sign -name "lighthouse.bok" -networks "10.20.30.1/24" -out-crt lighthouse.crt -out-key lighthouse.key
bok-cert sign -name "laptop.bok" -networks "10.20.30.2/24" -out-crt laptop.crt -out-key laptop.key
(umask 077; bok keygen > keys)
```

The names end with `.bok`, the zone of the network, see [Names of hosts](#names-of-hosts).

The CA is valid for one year, and the certificates of the nodes end with it. A longer time can
be set for the CA with `-duration`, for example `-duration 43800h` for five years. Certificates
of computers are not renewed automatically yet, and a node whose certificate has expired drops out
of the network. Note when they end, `bok-cert print -path FILE` shows it. Phones can be
[updated automatically](#updating-phones-automatically).

To renew the certificate of a computer, sign a new one with the same name, addresses and groups
into other files:

```
bok-cert sign -name "laptop.bok" -networks "10.20.30.2/24" -out-crt laptop-2.crt -out-key laptop-2.key
```

Replace certificate and key on the node, set the permissions as below, and run
`sudo systemctl reload bok`. No certificate can be valid for longer than its CA. Before the CA
ends, create a new one and change to it as described in
[section 7.2](doc/ARCHITECTURE.md#72-enrolment-of-phones) of the architecture document.

**Number of groups.** With `-groups`, a certificate contains groups to which firewall rules can
refer. It is part of the first packets of each connection. With too many groups or networks,
these become too long for some lines, and the node cannot connect there. About 70 groups with
names of ten characters fit without a warning, with the curve P256 about 65. Above that,
`bok-cert sign` warns, and so do `bok -test` and the log of the node. The certificate is
written nevertheless, and works wherever longer packets get through. If you see the warning,
use fewer or shorter groups.

`bok-cert` is Nebula's certificate tool, and the certificates are normal Nebula
certificates. Every node gets `ca.crt`, its own certificate and key, and the file
`keys`. The file `ca.key` stays where it is.

The configuration in `/etc/bok/config.yml` is a Nebula configuration with an additional
`bok` section. A lighthouse is a node with a fixed address that helps the others find
each other:

```yaml
# lighthouse
pki:
  ca: /etc/bok/ca.crt
  cert: /etc/bok/lighthouse.crt
  key: /etc/bok/lighthouse.key
lighthouse:
  am_lighthouse: true
listen:
  port: 23817
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{proto: icmp, host: any}]
bok:
  key_file: /etc/bok/keys
  public_addrs: ["203.0.113.10"]
```

```yaml
# laptop
pki:
  ca: /etc/bok/ca.crt
  cert: /etc/bok/laptop.crt
  key: /etc/bok/laptop.key
static_host_map:
  "10.20.30.1": ["203.0.113.10:23817"]
lighthouse:
  hosts: ["10.20.30.1"]
listen:
  port: 0
punchy:
  punch: true
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{proto: icmp, host: any}]
bok:
  key_file: /etc/bok/keys
```

`static_host_map` tells the laptop where to find the lighthouse on the Internet, and
`punchy` keeps the connection open through NAT routers. The firewall rules allow all
outgoing connections but only ping as incoming, so add rules for the services you want
to offer. Everything outside the `bok` section is described in the
[Nebula documentation](https://nebula.defined.net/docs/).

`public_addrs` lists all addresses under which other nodes reach this one. It is
recommended for lighthouses and relays. A peer that uses an address missing from the list cannot
connect. Nodes use IPv4 only, unless `listen.host` is set to `"::"`. Avoid port 4242, which is
known as Nebula's. Keep Nebula's private keys in files as shown and not in the configuration
itself, which is often readable for more users. Bok hides keys in its output, other tools do not.
If the path between nodes carries less than about 1400 bytes per packet, set a lower `tun.mtu`.
Before you add more lighthouses, or one at home, read [doc/NETWORKS.md](doc/NETWORKS.md).

Then set the permissions, check the configuration and start:

```
sudo find /etc/bok -maxdepth 1 -type f -exec chown root:bok {} + -exec chmod 640 {} +
sudo -u bok bok -test -config /etc/bok/config.yml
sudo systemctl enable --now bok
```

Bok refuses to start if the `bok` section is missing or wrong. There is no mode without
the disguise.

A notebook that changes to another network reconnects within about a second (since version 1.4.0,
only on Linux). To switch this off, set `watch_network: false` in the section `bok`.

Two settings are needed in special cases. Both are described in bok-config(5):

- **Other VPNs on the same computer.** A node offers all its addresses to the others, also those
  of other VPNs. Bok could then run inside one of them. `lighthouse.local_allow_list` prevents it.
- **Lines that let packets pass in one direction only.** Two nodes with such a line between them do
  not switch to the relay by themselves, as with plain Nebula. `lighthouse.remote_allow_list`
  makes them use it.

### If you already have a CA

An existing CA, for example that of a company, cannot sign Bok's certificates, because Nebula
uses its own certificate format. It can vouch for the CA of the VPN: let it issue an ordinary
certificate for signing, and sign the file `ca.crt` with it:

```
openssl cms -sign -binary -in ca.crt -signer vpn-admin.crt -inkey vpn-admin.key \
  -md sha384 -outform PEM -out ca.crt.p7s
```

Everybody who has the certificate of the existing CA can then check the file before using it:

```
openssl cms -verify -binary -content ca.crt -in ca.crt.p7s -inform PEM \
  -CAfile company-ca.crt -purpose any -out /dev/null
```

Bok itself does not check this signature. On the nodes, only `ca.crt` counts, so keep `ca.key`
offline and protect it with a passphrase (`bok-cert ca -encrypt`).

### Adding a phone

Install the [app](https://github.com/tigrino/bok-android-client/releases) on the phone, which
needs Android 8.0 or newer. It also finds the computers of the network by name, see
[Names of hosts](#names-of-hosts). Their VPN addresses always work.

There are two ways. An invitation is quick, a request is safer, because the private key never
leaves the phone. Both work on Linux only, in the directory with `ca.crt`, `ca.key` and `keys`,
the file with the network key.

**Invitation.** Create the settings for phones once, from the configuration of a node:

```
sudo bok invite -settings > phone.yml
```

If the network has several lighthouses, take an ordinary node, because the configuration of a
lighthouse names only itself. `-config` reads another file than `/etc/bok/config.yml`.

Then invite each phone with a name of its own:

```
bok invite tablet
```

The program shows the name, address and groups that it is going to sign, and then a sequence of
small QR codes. Scan them with the app until it has all of them. Nothing else has to be typed
on the phone.

The codes contain the private key of the phone and the network key. **Whoever photographs them
can join as this phone.** Show them only in person, and only while the phone scans them. If
somebody else could have seen them, treat the phone as lost.

For a phone elsewhere, `bok invite -file tablet.invite tablet` writes an encrypted file and
shows a password. Send the file by e-mail or messenger, and read the password to the user by
telephone. Never send both the same way.

The address is the next free one according to the certificates in this directory. The
certificates of the nodes should therefore be here as well. `-networks` and `-groups` set
address and groups, `bok invite -h` lists all flags. The same command with the same name renews
a certificate, and also delivers a new network key or changed settings. Update `phone.yml` when
lighthouses or the block list change.

The certificates of the phones are kept in the directory `phones`. `bok invite -list` shows
them with the fingerprints that you need to block a lost phone.

**Request.** The phone creates its private key itself and never gives it away. The app shows a
request, which the user sends as a file or text, and a code. Save the request to a file on the
computer with the CA key. `phone.yml` is the same as for an invitation, or any other
configuration without the options `ca`, `cert` and `key`:

```
bok enroll -networks 10.20.30.7/24 -template phone.yml -out phone.reply request.txt
```

`bok enroll -h` lists all flags.

Never paste the text from the phone into a terminal. It comes from somebody else and could
contain more than the request.

The program asks for the code. Type it, do not paste it. Get it from the user **by
telephone or in person**, not the way the request came. Whoever controls that way could
otherwise replace both and join your network.

If the phone does not know the network yet, the app also asks for the **code of the network**.
It protects the phone from a reply that somebody else has made. The program shows it before the
question and again at the end. Read it to the user in the same call, and never send it in a
message. The code is the same for all phones, and this command shows it at any time:

```
bok network-code ca.crt
```

If the program warns that the phone gets no groups although other phones have some, press Enter
without a code, and repeat the command with `-groups`. Otherwise the phone connects, but
computers that let only certain groups in do not answer it. `bok invite` warns in the same way.
There, answer no.

Before you type the code, read the name, addresses and groups that the program shows. They are
exactly what it signs. The phone will trust every CA in the list, not only the one that signs.

The reply is encrypted for this phone and can be sent by e-mail or messenger. `-qr` also
shows it as a QR code. The same command renews a certificate and delivers a new network
key or configuration. Each time, the phone creates a new request.

Request and reply can be recognised as messages of Bok. Where this is a risk, use QR codes
in person.

Keep the file `phone.reply.crt`. If the phone is lost, you need the fingerprint in it to
block the phone. It is also the beginning of the file for [updates](#updating-phones-automatically).
If you move it to the directory `phones`, `bok invite` knows this phone as well and
can renew its certificate. [Section 7.2](doc/ARCHITECTURE.md#72-enrolment-of-phones) of the
architecture document describes what to do then, and how to change the CA.

### Names of hosts

A phone reaches a computer of the network by its name, for example `nas.bok`. This needs version
1.1.0 or newer of Bok on a lighthouse and of the app. The other nodes can keep version 1.0.0.
Computers do not use the names. Enter them in `/etc/hosts` there.

**How it works.** The phone gets the list of names from the lighthouses through the VPN and keeps it,
so names also work when no lighthouse answers. It checks each entry itself, because the names come
from the certificates that your CA has signed. Names that end with `.bok` are answered on the phone
and never leave it while the VPN runs, except in programs with a DNS server of their own. All other
names go to the DNS server that the phone would use without the VPN.

**Give every node its complete name,** `nas.bok`, when you create its certificate. `.bok` is the
zone of the network. A network can use another one, for example a domain of your own such as
`bok.example.com`. Exactly one part may stand in front of the zone, with letters, digits and
hyphens only. A certificate that is just named `nas` counts as `nas.bok`. Nodes with other names,
such as `desk.lab`, work as before but cannot be found by name.

**A lighthouse collects the names itself.** It takes them from the certificates of the nodes that
contact it and stores them in `/var/lib/bok/names`, so a node that is switched off stays in the
list. This command shows them, and why a node has no name. It knows only the list of this lighthouse,
so call it on each one if you have several:

```
sudo bok ctl bok-names
```

**Every member of the network can read the list.** It contains the names, addresses and groups of
all nodes. A lighthouse hands it out without being told to, also after an upgrade from 1.0.0. Whoever
does not want this switches it off in the configuration of every lighthouse:

```yaml
bok_names:
  enabled: false
```

**Ambiguous names.** If two certificates have the same name and different addresses, neither is
answered, because a phone could otherwise send the password of one computer to another one.
`bok ctl bok-names` shows both with their fingerprints, the newest first. What to do depends on the
reason:

- *A computer got a new address:* put the fingerprint of its **old** certificate into `pki.blocklist`
  on every lighthouse and reload. If it was called just `nas` before, look again afterwards. A still
  older certificate can appear, which has to be blocked as well.
- *Two computers have the same name:* sign a new certificate with another name for one of them and
  install it. Only then block its old one. A computer whose certificate is blocked is cut off.

**After a theft,** always block the old certificate, also if the computer has a new one and
everything seems to work. Otherwise the name can lead to the thief once the new certificate has
expired.

`bok invite` and `bok enroll` warn before they sign a name that is taken, or an address that belongs
to another computer. They compare with the certificates in the current directory and in `phones`, and
on a lighthouse, as root, with its list.

**Devices without Bok,** such as a printer behind a node, get a fixed name in the settings for phones.
In this example, the printer 192.0.2.10 is in a network behind the node `nas.bok`, 10.20.30.5. Three
things are needed:

```
# 1. certificate of the node with the network behind it
bok-cert sign -name nas.bok -networks 10.20.30.5/24 -unsafe-networks 192.0.2.0/24

# 2. config.yml of the node, in the section firewall. Without local_cidr a rule covers only the
#    node itself. The node also has to forward packets (net.ipv4.ip_forward), and the printer
#    needs a route back to 10.20.30.0/24 or address translation on the node
  inbound:
    - {port: 631, proto: tcp, group: phones, local_cidr: 192.0.2.10/32}

# 3. phone.yml, then a new reply or invitation for each phone
tun:
  unsafe_routes:
    - {route: 192.0.2.10/32, via: 10.20.30.5}
bok_names:
  hosts:
    printer: 192.0.2.10
```

`bok invite -settings` copies zone and fixed names from the configuration of the node, but no routes.
In version 1.0.0 it leaves them out without a word. About 64 short fixed names fit into the QR codes
together with the usual settings. All options are described in bok-config(5).

**What to expect on the phone**

- A new computer can be unknown for up to 50 seconds after it has contacted a lighthouse,
  and for some minutes in a network with hundreds of nodes.
- Chrome sends `nas.bok` in its address bar to the search engine. Type `nas.bok/` or
  `http://nas.bok`.
- While the VPN is off, `nas.bok` goes to a foreign DNS server, which could answer with an address
  of its own.
- With a fixed provider for Private DNS in the settings of Android, no names of the VPN work.
- Phones cannot reach a DNS server that runs on the first lighthouse, unless the section `dns` of
  their settings names it.
- If all traffic goes through the VPN, lookups of other names still use the network below it. The
  section `dns` with `match_domains: []` changes that.
- One lighthouse can hand out the names of about 700 nodes. With more, some are missing, and a name
  that was signed twice can lead to the wrong computer.

### Updating phones automatically

A phone needs a new certificate before the old one ends, new settings when something in the network
changes, and now and then a new network key. With updates, all of this arrives without an action
on the phone. This needs version 1.3.0 or newer of Bok on the lighthouses and of the app. It is
off unless you switch it on in two places.

**How it works.** `bok update` makes a package for one phone, with its certificate, the CAs, the
network keys and the complete settings. It is signed with your CA key and encrypted for this phone.
You copy it to the lighthouses. They cannot read it, and hand it to this phone when it asks, about
once an hour. The app starts the VPN again with the new settings, so the connection is unsteady for
some seconds. If no lighthouse answers with them, the phone goes back to the old ones.

**1. Allow it on the phones.** Add this to `phone.yml`, then invite the phones. A phone that is in
the network already needs one more invitation or reply with it. The app shows it on the page
before joining, and the user can switch updates off or be asked each time.

```yaml
bok_updates:
  fetch: true
```

**2. Prepare the lighthouses.** Do this on each one, and reload:

```
sudo install -d -o root -g bok -m 750 /etc/bok/updates
```

```yaml
# config.yml of a lighthouse
bok_updates:
  directory: /etc/bok/updates
```

**3. Make a file for each phone with its certificates.** `bok invite` has put the certificate into
the directory `phones`. Give it a name that stays the same, for example `phones/tablet.crt`. From now
on `bok update` keeps all certificates of this phone in it, the newest first.

**4. Make the packages,** in the directory with `ca.crt`, `ca.key`, `keys` and `phone.yml`:

```
mkdir -p updates
bok update -cert phones/tablet.crt -groups phones -template phone.yml -out updates/tablet.update
```

The program signs a new certificate if the present one is older than 30 days or if the groups have
changed. If there is nothing to do, it writes nothing and ends with exit code 3. So a timer can call
it every night for every phone:

```sh
#!/bin/sh
# One line for each phone in the file "list": its name and its groups, separated by a space
cd /srv/bok-ca || exit 1
mkdir -p updates
failed=0
while read -r name groups || [ -n "$name" ]; do
    bok update -cert "phones/$name.crt" -groups "$groups" -template phone.yml \
        -out "updates/$name.update" -ca-passphrase-file passphrase
    case $? in 0|3) ;; *) failed=1 ;; esac
done < list
for host in lighthouse1 lighthouse2; do
    rsync --chmod=F644 updates/*.update "root@$host:/etc/bok/updates/" &&
        ssh "root@$host" systemctl reload bok || failed=1
done
exit $failed
```

Copy the packages, do not move them. Without the last one, the program makes a new package each
time, and each phone starts its VPN again.

**The computer that signs needs strict protection.** The CA key is always at hand there. Whoever can
change `phone.yml` or the list changes the settings of all phones with the next call.

**What has arrived** is shown on each lighthouse:

```
sudo bok ctl bok-updates
```

`offered` is the time of the package on this lighthouse and `used` that of the settings on the phone.
With `-json`, a monitor can read it. Look at a phone that does not follow for long, at the problem
`unreached`, which means that the phone went back to its old settings, and at every time that none of
your packages has: then somebody else has signed it. After `unreached`, correct the settings. To offer
the same package again, delete `updates/tablet.update.state` and make it once more.

**Try a changed `phone.yml` on one phone first.** A phone goes back only if no lighthouse answers.
It does not notice a firewall rule that is too strict or a wrong address of another computer.

**Lost phone.** First block all of its certificates that have not ended, on all lighthouses, and
reload. `bok-cert print -path phones/tablet.crt` shows the fingerprints. Then change the network key.
In the other order the finder gets the new key as well.

**Other groups.** Take a group away with the next package, wait until the lighthouse shows it as used,
and then block the earlier certificates of this phone if it must not be able to use them any more. If
you block them first, the phone can fetch nothing.

**Changing the network key.** Nodes accept all keys in their file and send with the first one.

1. All lighthouses and computers: the old key first, the new one second.
2. All phones: packages with the new key first and the old one second. Wait until all phones use them,
   for example 90 days.
3. All lighthouses and computers: the new key first. A phone that is still without it is cut off now
   and needs an invitation.
4. All phones: packages with the new key only. Then remove the old one everywhere.

**Changing the CA.** Begin a year before it ends, because all certificates end with it.
`both.crt` contains the old and the new CA certificate, and `new.crt` first the new one, then the
old one.

1. All computers get both CA certificates. Phones: packages with `-ca-crt both.crt` and the old key.
2. When a phone uses this package: `-ca-crt new.crt -ca-key new.key`. Computers get certificates of
   the new CA, one lighthouse last of all.
3. When nothing uses the old CA any more: packages and computers with the new CA certificate only.

A phone that is off for so long that its certificate ends needs a new invitation. After an invitation,
the phone has a new key, and `bok update` needs its new certificate in a new file. Keep the old file
until all certificates in it have ended.

### Changing the network key

This works without an interruption, in three rounds. Run `sudo systemctl reload bok` on a
node after every change, and finish each round on all nodes before starting the next one.
`bok ctl bok-status` shows which keys a node has loaded. A node that is offline and misses
the rounds is cut off until it gets the new key by another way. Phones get the new key
with an [update](#updating-phones-automatically), a new invitation or a reply. Updates need a
waiting time in between, which is described there.

1. Add the new key to `keys` as the second line.
2. Move the new key to the first line.
3. Remove the old key.

## Documentation

The manual pages bok(1), bok-cert(1) and bok-config(5) describe the commands and the
configuration, [doc/examples](doc/examples) contains configurations for a lighthouse, a
relay and a normal node.

[doc/NETWORKS.md](doc/NETWORKS.md) describes how nodes find each other: lighthouses, relays,
home routers, devices on the move, a LAN without the Internet, and networks that filter UDP.

[doc/ARCHITECTURE.md](doc/ARCHITECTURE.md) contains the goals and threat model, the
analysis of Nebula's packets, the complete design with its test results, and the
decisions taken. [doc/DESIGN.md](doc/DESIGN.md) fixes the details of the implementation:
packages, exact formats with test vectors, errors, messages, commands and counters.

## Contributing

- This repository is public. Never commit keys, tokens, certificates, real configuration
  files, packet captures, local paths, personal notes, or real host names, network names,
  addresses and other details of a deployment. Review `git diff --cached` before each
  commit. `.gitignore` is a safety net, not a check. Examples use 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and `example.com`, and 10.20.30.0/24 inside
  the VPN.
- Changes to Nebula go into `patches/`, stay as small as possible and are listed
  in section 7 of the architecture document. `vendor/` is
  generated and not committed.
- Everything builds and is tested locally with `make`. There are no builds on GitHub.
- Documentation belongs into `doc/`, apart from this file.

## Licence

Bok is published under the [MIT licence](LICENSE), copyright 2026 Albert 'Tigr'
Zenkoff. Nebula is copyright Slack Technologies, Inc. and also under the MIT licence.
Bok is an independent project and not connected with the Nebula authors.
