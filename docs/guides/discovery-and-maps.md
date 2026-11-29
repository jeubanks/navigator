# Discovery and maps

Three commands help you learn a network you have not seen before:

| Command | Logs in? | What it does |
|---------|----------|--------------|
| `nav scan` | never | Sweeps address ranges and says what answered and what it probably is. |
| `nav map` | yes, to inventory targets | Reads neighbours, MAC tables and ARP from your devices and draws how they connect. |
| `nav discover` | to inventory targets, and to new devices only if you allow it | Maps, follows neighbours outward, saves the map, and proposes new targets. |

All three are read-only.

## Scanning a range

```sh
nav scan 10.0.10.0/24
nav scan 10.0.10.1-50 --timing cautious
nav scan auto                       # this laptop's own subnets
nav scan auto:en0                   # one interface's subnet
```

```
ADDRESS      MAC                NAME              PLATFORM  OPEN                  SEEN BY   GUESS
10.0.10.1    08:55:31:86:f6:64  rb4011 (gateway)  routeros  22,80,8291,8728,8729  mndp,tcp  RouterOS: MNDP, ROSSSH greeting, Winbox port open
10.0.10.20   -                  sc745             linux     22,80,443,445         tcp       OpenSSH greeting (likely Linux): SSH-2.0-OpenSSH_10.5
10.0.10.23   -                  -                 -         80,443                tcp       web server: nginx; hue personal wireless lighting
```

How it finds hosts, without any login:

- TCP connects to a short port list. The first three ports (22, 80, 443)
  are tried on every address; the rest only on hosts that are up.
- Your laptop's ARP table, which lists every host on a local subnet that
  answered anything.
- The SSH greeting, plus an HTTP `GET /`, the TLS certificate name and
  reverse DNS (`--no-identify` turns those three off).
- MikroTik MNDP announcements on UDP 5678 (`--no-mndp` turns this off).
  MikroTik devices announce themselves, so you may see MikroTiks outside
  the range you asked for.
- With `--icmp`, one ping per address.
- With `--snmp keyring:<name>`, one SNMP v2c GET of the system group. nav
  never sends a community unless you give it one.

### Be polite

`--timing` sets the pace: `cautious` (50 probes a second), `balanced` (200,
the default) or `aggressive` (1000). Use `cautious` on customer networks
and anything with an IDS. Ranges over 4096 addresses need `--yes`.
Addresses under `discovery.ignore` in the inventory are never probed.

### On more than one network

If your laptop is on several networks (office LAN plus VPN, say), nav will
not guess which to sweep. Give it a range or an interface: `--range
10.0.10.0/24` or `--range auto:en0`.

### macOS: empty ARP table

On macOS the terminal app needs Local Network access, or the ARP table
reads back empty and hosts show no MAC. Allow it in System Settings >
Privacy & Security > Local Network.

## Drawing the map

```sh
nav map
```

```
rb4011 (RB4011iGS+, 7.25)  10.0.10.1
`- [ether1] -- [ether1] Switch1 (CRS328-24P-4S+, RouterOS 7.24.2)  10.0.10.2        reported  cdp,lldp,mndp
   |- [ether2] .. unmanaged segment (2 hosts)                                       inferred  fdb
   |- [ether3] -- [eth0] Ruckus-AP1 (Ruckus)  10.0.10.70                            reported  lldp
   |  `- ... 12 hosts behind it (--hosts lists them)
   |- [sfp-sfpplus1] -- [sfp-sfpplus1] Switch2 (CRS328-24P-4S+, 7.24.2)  10.0.10.3  reported  cdp,lldp,mndp
   |  |- .. navdev (Linux 10.3)  10.0.10.87                                         inferred  fdb
```

nav reads LLDP, CDP and MNDP neighbours, bridge MAC tables, ARP,
interfaces and bonds from your MikroTik, SNMP and Linux targets, and
stitches them into one picture. The tree starts at the default gateway
(`--root <device>` picks another). `--hosts` lists the end hosts one by
one instead of counting them.

### How sure is each link?

Every link says how nav knows about it:

| Word | Drawn as | Means |
|------|----------|-------|
| `confirmed` | `--` | Both ends see each other (LLDP, CDP or MNDP). |
| `reported` | `--` | One end sees the other. Typical when nav could read only one of the two. |
| `inferred` | `..` | A MAC address learned on a switch port. There may be an unmanaged switch or a hypervisor in between. |
| `assumed` | `??` | Only an ARP entry. The weakest evidence. |

`==` is a LAG (bond) and `~~` a neighbour heard on a VLAN interface.

### Other views

```sh
nav map links                       # one row per link: device, port, peer, peer port, confidence
nav map links -o csv > links.csv    # for a spreadsheet
nav map -o dot | dot -Tsvg > map.svg    # Graphviz picture
nav map -o mermaid --hosts > map.md     # paste into a wiki or a ticket
nav map -o json                     # the whole snapshot
```

### Saved maps

```sh
nav map --save
```

saves the map as the network's *snapshot*. After that, `nav map`,
`nav map check` and `nav check` use the snapshot without contacting
anything. `--rescan` reads the devices again; `--from <file>` draws an
older one. `nav discover` saves a snapshot too.

Keep separate maps for separate networks with `--network <name>` (a
management network and a storage network, say).

```sh
nav map diff                        # the latest snapshot against the one before
nav map diff previous latest -o json
```

`nav map diff` exits with code 2 when the map changed.

## Checking the map

```sh
nav map check
nav map check --rescan --new-devices
```

The topology checks compare both ends of every link: VLANs, MTU, speed,
duplex, LAGs, loops, and servers whose VLANs or MTU do not fit their
switch port. A value nav does not know on both ends is never reported, so
on a network where nav reads only some devices most of these will be
`skip`. Add the other switches to the inventory to get more out of it.
`--new-devices` also warns about devices the previous snapshot did not
have.

What each finding means, and how to fix it:
[check reference, topology section](../reference/checks.md#topology-across-links).

## Discovering new devices

```sh
nav discover
nav discover --range 10.0.10.0/24 --timing cautious
nav discover --write                # add what it found to navigator.yaml
```

`nav discover`:

1. sweeps the ranges you give it, like `nav scan` (optional);
2. maps your inventory targets;
3. follows their LLDP, CDP and MNDP neighbours, up to `--depth` hops
   (default 3);
4. saves the map as the network's snapshot;
5. lists the new devices it found as *proposals*, and with `--write` adds
   them to the inventory after showing them and asking (`--yes` skips the
   question). The rest of the file is left as it was.

### The scope is a hard fence

nav never contacts an address outside the scope, and tells you how many
neighbours it skipped because of it. The scope is `--scope <cidr>`, else
`discovery.networks.<name>.scope` in the inventory, else the swept ranges
and the subnets of the mapped devices.

### When does discover log in to a new device?

Only when you allow it. A neighbour that is not in your inventory is just
proposed, unless:

- an access profile that matches it has `discover: true`, or
- `discovery.credentials` lists a login for its platform.

```yaml
access:
  routeros:
    match: {platform: routeros}
    transport: ssh
    user: nav-ro
    credentials: file:~/.ssh/nav_ed25519
    discover: true          # discover may log in to new RouterOS devices with this

discovery:
  credentials:
    linux: [access:linux, agent]
    snmp: [keyring:snmp-ro]      # communities to try on SNMP devices
  ignore:
    - 10.0.0.250            # never contacted or proposed
```

Leave `discover` off on a network where you have been cleared for some
devices and not others.

### Starting from nothing

With no inventory at all:

```sh
nav discover --range 10.0.10.0/24 --write
```

sweeps, maps what it can, and writes a new `navigator.yaml` that lists
every option (unused ones commented out) with the proposals as targets.
`nav init` does the same with questions, and is usually the nicer way in.

### Saving discovery settings

So you do not have to type the flags each time:

```yaml
discovery:
  networks:
    dc1:                                   # nav discover --network dc1
      ranges: [10.0.10.0/24, 10.0.20.1-50]
      scope: [10.0.0.0/16]
      depth: 2
      timing: cautious
```

## Linux hosts on the map

Linux hosts appear on the map from their own `ip neigh`, `bridge fdb` and,
when lldpd is installed, `lldpctl`. lldpd is optional: without it nav
places a host by its MAC in the switch's table (an `inferred` link). Some
hypervisor bridges (Proxmox's, for one) drop LLDP, so a VM may never see
its switch even with lldpd running. `lldpctl` needs sudo.

Containers show up behind their host's bridge. With `collector_push: true`
nav can place each one on its own veth; see [Containers](containers.md).
