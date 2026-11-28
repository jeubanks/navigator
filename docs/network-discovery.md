# Network discovery and topology mapping

Status: design agreed, including the phase placement below. Step 10 is
built: the `Mapper` capability, `topology.Observations` and the link
confidence rules (`topology.Links`) in `pkg/topology`; Mappers for MikroTik,
SNMP and Linux; merge into devices and links (`topology.Build`), the
snapshot store, `nav map` / `nav map links` with text, table, JSON, YAML,
DOT, Mermaid and CSV output (see "What nav map does today"), the topology
checks (`nav map check`, and `nav check` from the latest snapshot), and
`nav discover` with crawl, scope, discovery credentials and `--write` (see
"What nav discover does today"). Step 12 is built too: the sweep (`nav
scan`, `nav discover --range`, auto subnets, a starter inventory) with OS
neighbour tables, identify, SNMP sysDescr and the MNDP listener (see "What
the sweep does today"). Not built yet: OUI vendor names, network identity
from the gateway MAC, adaptive per-host timeouts and `nav map diff`.

This document describes how `nav` finds devices on a network, feeds what it
finds into the inventory, and draws the network as a topology map in the CLI
(text, JSON/YAML, Graphviz, Mermaid) and later the TUI. It extends
[design.md](design.md): discovery is built from the same module registry,
transports, engine and output packages.

## Inspiration: Meshwork

[Meshwork](https://github.com/influxnetwork/meshwork) is an Electron desktop
app (TypeScript, React) that scans a local network and draws its map. We
studied its README, roadmap and source for ideas.

**License.** Meshwork is GPL-3.0. Navigator is MIT. Copying or translating
Meshwork code into Navigator would make the combined work GPL, so **no code,
tables or test data are taken from Meshwork.** We borrow ideas and
behaviour, which copyright does not cover, and write our own implementation
from public standards (IEEE 802.1AB LLDP, the BRIDGE, Q-BRIDGE, IF and IP
MIBs, RouterOS documentation). The project also reserves its name and logo,
so Navigator never uses either.

What Meshwork does, in short:

1. **Find hosts** without admin rights: TCP connect probes on a small set of
   "liveness" ports, the system `ping`, and the operating system's ARP
   (neighbour) table. Speed presets (cautious, balanced, aggressive) and
   adaptive per-host timeouts.
2. **Identify** each host: reverse DNS, mDNS, NetBIOS, SSDP/UPnP, ONVIF,
   HTTP title and `Server` header, TLS certificate names, the SSH greeting,
   and the IEEE OUI registry for the vendor. Every reply is size-capped and
   time-limited.
3. **Read managed switches** over SNMP v2c, read-only: LLDP and CDP
   neighbours, MAC (FDB) tables from BRIDGE-MIB and Q-BRIDGE-MIB, ARP via
   IP-MIB, 802.1Q VLANs, spanning tree port states, PoE and interface
   counters.
4. **Build a map** in which every device is keyed by MAC and every link
   carries how it is known: a link a switch confirmed is solid, a link no
   switch saw is drawn dashed as *assumed*.
5. **Analyse** the map: loops (a switch that hears its own LLDP on another
   port), native VLAN and duplex mismatches between the two ends of a link.
6. **Export** PNG/SVG, a connections CSV (switch, port, VLAN, PoE, path to
   gateway) and a PDF site report.

Ideas we adopt:

| Idea | Why it matters for nav |
|------|------------------------|
| Evidence and confidence on every device and link | A map that shows guesses as facts is worse than no map. Every edge in nav says where it came from. |
| Unknown is left blank, never guessed | Exports and JSON leave a field empty rather than invent a port or VLAN. |
| Network identity from the gateway's MAC | Two sites that both use `192.168.88.0/24` (the RouterOS default) stay separate scan histories. |
| No admin rights for a basic scan | TCP connect and the OS neighbour table work on a locked-down Windows or Mac laptop. Raw ICMP is optional. |
| Size caps and time limits on every probe | A misbehaving device cannot stall or flood a scan. |
| Timing presets | `cautious` for production networks, `aggressive` for a lab. |
| Loop and mismatch analysis | These become ordinary nav checks with pass/warn/fail. |
| Device "new since last scan" | Falls out of nav's baselines and drift. |
| Read-only by design | Discovery and mapping never change device config. |

Where nav deliberately differs:

- **Authenticated APIs first, SNMP second.** nav already holds credentials for
  the switches and hosts in its inventory. RouterOS REST, `ip -j` on Linux
  and the Kubernetes API give richer and more reliable data than SNMP v2c, so
  SNMP is the fallback for vendors nav has no module for.
- **Crawl, not only sweep.** nav can follow LLDP/MNDP/CDP neighbours from a
  seed switch to the next managed device, within an explicit scope.
- **CLI first, text formats out.** nav has no canvas. It emits text, JSON,
  Graphviz DOT and Mermaid, and lets Graphviz or a Markdown viewer do layout.
- **The inventory is the source of truth.** Scans *propose* targets. Nothing
  is written to `navigator.yaml` unless the user asks.

## Concepts

- **Scan:** one run of discovery. It produces a *snapshot*.
- **Snapshot:** devices, interfaces, links, addresses and evidence as seen at
  one time, stored on disk and comparable with earlier snapshots.
- **Network:** a named history of snapshots, identified by the gateway MAC of
  the local subnet or by the scanned ranges when nav is not on that subnet.
- **Observation:** one fact from one source, for example "sw-core port
  ether5 has LLDP neighbour sw-rack2 port sfp-sfpplus1". Observations are
  merged into devices and links.
- **Proposal:** a target nav suggests adding to the inventory.

## Architecture

```
            seeds (CIDRs, ranges, inventory targets)
                          │
          ┌───────────────┴────────────────┐
          ▼                                ▼
  pkg/discovery/sweep              module Mapper (authenticated)
  TCP/ICMP probes, OS ARP,         mikrotik: REST /ip/neighbor, bridge host…
  identify (SSH, HTTP, TLS,        linux: ip -j link/addr/neigh, lldpctl
  mDNS, MNDP listen, rDNS, OUI)    kubernetes: nodes → host addresses
          │                        snmp (later): LLDP/BRIDGE/Q-BRIDGE MIBs
          │                                │
          └──────────► observations ◄──────┘
                           │
                           ▼
                 pkg/topology/merge
          device identity, link pairing, confidence
                           │
            ┌──────────────┼────────────────┬──────────────┐
            ▼              ▼                ▼              ▼
     snapshot store   inventory         topology       renderers
     (history, diff)  proposals         checks         text/json/yaml/
                      (nav discover     (loops,        dot/mermaid/csv,
                       --write)          mismatches)   TUI map view
```

New packages:

| Package | Purpose |
|---------|---------|
| `pkg/topology` | Graph model (devices, interfaces, links, evidence), merge, analysis, snapshot store and diff. No I/O except the store. |
| `pkg/topology/render` | Text tree, links table, DOT, Mermaid, CSV. JSON/YAML go through `pkg/output`. |
| `pkg/discovery` | Unauthenticated sweep: range parsing, probes, OS neighbour table, identify, OUI lookup, timing profiles. |
| `pkg/discovery/mndp` | MikroTik Neighbor Discovery Protocol listener (UDP 5678). |
| `pkg/transport/snmp` | SNMP v2c/v3 client wrapper (later phase). |

### Module capability: `Mapper`

The existing `Discoverer` returns `[]inventory.Target` and stays as it is,
for modules that can list targets directly (Kubernetes nodes). Topology needs
richer data, so a new optional capability is added beside it:

```go
// Mapper reports what a target knows about the network around it.
type Mapper interface {
    Map(ctx context.Context, env *Env) (*topology.Observations, error)
}
```

`topology.Observations` is the per-target raw material: the device's own
identity, its interfaces, and the tables it holds about others.

```go
type Observations struct {
    Source     string          // target name, or "sweep"
    Device     DeviceInfo      // identity, model, serial, version, chassis MAC
    Interfaces []Interface     // name, type, MAC, MTU, speed, duplex, oper status, LAG members, PVID
    Addresses  []Address       // IP/prefix on interface
    Neighbors  []Neighbor      // LLDP/CDP/MNDP: local port, remote identity, remote port, mgmt IP, MAC, platform, caps
    FDB        []FDBEntry      // MAC, VLAN, port, local/dynamic
    ARP        []ARPEntry      // IP, MAC, interface
    VLANs      []VLAN          // ID, name, tagged and untagged ports
    Routes     []Route         // default route and connected subnets, for gateway inference
}
```

Modules translate vendor data into these structs. All graph logic lives in
`pkg/topology`, so a new vendor only writes a parser. The structs are
deliberately vendor-neutral, because most sites will be read over SNMP: a
generic SNMP module fills the same fields from IF-MIB (interfaces),
BRIDGE/Q-BRIDGE-MIB (FDB, VLANs, PVID), LLDP-MIB (neighbours), IP-MIB (ARP,
addresses, routes) and ENTITY-MIB (model, serial), with nothing
MikroTik-specific in the model. Routing and LAG state (`Observations.Routing`,
`Observations.LAGs`) follows the same rule, for BGP4-MIB, OSPF-MIB and
IEEE8023-LAG-MIB later.

### Graph model

```go
type Snapshot struct {
    Schema    string    // "nav.topology/v1"
    Network   NetworkID // fingerprint, CIDR, gateway IP and MAC
    StartedAt, FinishedAt time.Time
    Devices   []Device
    Links     []Link
    Warnings  []string  // sources that failed, partial data
}

type Device struct {
    ID         string            // stable key, see "Device identity"
    Name       string            // identity / sysName / hostname / rDNS
    Role       Role              // router, switch, ap, host, k8s-node, unknown
    Vendor     string            // OUI or module
    Model, OS, Version, Serial string
    MACs       []string
    Addresses  []string
    Interfaces []Interface
    Target     string            // inventory target name if managed
    Managed    bool              // nav read it with credentials
    Confidence Confidence        // for Role/OS guesses
    Evidence   []Evidence
}

type Link struct {
    A, B       Endpoint          // device ID + interface name (may be empty)
    Kind       LinkKind          // physical, lag, wireless, logical
    Confidence Confidence        // confirmed | reported | inferred | assumed
    VLANs      []int
    Speed      int64
    Evidence   []Evidence
}

type Evidence struct {
    Source string // target name or "sweep"
    Method string // lldp, mndp, cdp, fdb, arp, tcp, mdns, snmp…
    Detail string
    Seen   time.Time
}
```

### Device identity

Devices are merged in this order of strength:

1. Inventory target name, when an observation comes from a managed target.
2. Serial number (RouterBOARD serial, DMI serial).
3. Chassis MAC from LLDP, or the bridge/base MAC of a managed device.
4. Any interface MAC seen on a managed device (so a router with several
   addresses appears once).
5. MAC from ARP or FDB for unmanaged hosts.
6. IP address alone, last and weakest, only within one snapshot.

LLDP chassis IDs differ from bridge MACs on some vendors, so the matcher
also tries management IP and normalised hostname (lower case, domain
stripped), as Meshwork does. Interface names are normalised for matching
(`GigabitEthernet1/0/1` ≡ `Gi1/0/1`, case and spaces ignored) but the
original name is kept for display.

### Link confidence

| Level | Rule | DOT style | Mermaid |
|-------|------|-----------|---------|
| `confirmed` | Both ends report each other (LLDP/MNDP/CDP), or one end reports it and the other end's port and MAC agree | solid | `---` |
| `reported` | Only one managed end reports the neighbour | solid, grey | `---` with label |
| `inferred` | A port's FDB holds exactly one non-local MAC (an edge port), or a host's MAC is learned on that port of the closest switch | dotted | `-.-` |
| `assumed` | A host was found by sweep but no switch shows where it is plugged in. It is attached to its subnet's gateway or to a subnet node | dashed | `-.-` with `?` |

FDB inference finds the switch nearest a host by choosing the port where the
MAC is learned that is not an uplink (when several switches learn it on edge
ports, the port with the fewest hosts wins (an uplink is a port with an LLDP/MNDP
neighbour that is a switch, or a port with many MACs)). A link on a port with
several unmanaged MACs goes to an "unmanaged segment" node rather than
pretending the hosts plug in directly. A MAC learned only on an uplink to a
neighbour nav does not read (an unmanaged switch or an AP heard over LLDP)
is placed *behind* that neighbour, as an `inferred` link with no port: the
host is somewhere past it. Managed hosts without LLDP (a Linux box with no
lldpd) are placed by the same rules from their own MACs.

Bonded ports (RouterOS bonding, Linux bond, LACP) become one `lag` link with
member links listed.

### What nav map does today

`nav map` reads the selected inventory targets live, runs every module's
`Mapper` (MikroTik over SSH or REST, SNMP, Linux), and draws the result.
`--save` stores the snapshot and `--from latest` (or `--from <file>`) draws
a saved one without contacting anything. Once the network has a saved
snapshot (from `nav discover` or `--save`), `nav map` with no target
selection draws the latest one and says so on stderr; `--rescan`, `--save`,
`-t/-g/-l/--kind` or `-m` read the targets instead. Rules beyond the ones
above:

- One device read by several targets (switch1 over SSH and over SNMP) is
  merged by serial, chassis MAC or identity, and lists both targets.
- A neighbour heard on a VLAN or bridge interface (RouterOS MNDP/CDP on
  `MGMT_VLAN`) is a `logical` link, dropped when a port-level link to the
  same device exists. Several logical links to one device become one.
- Links on members of one LAG fold into a single `lag` link that lists the
  member pairs.
- RouterOS sends remote ports as `<bridge>/<port>`; the bridge prefix is
  removed when the peer is MikroTik or has that bridge.
- A host's own ARP table is used for addresses, never for links, so a Linux
  target does not draw a star to every host it has talked to.
- The root is `--root`, else the device most default routes point at (it
  is then shown as a router), else the managed device with most links.
- Text and Mermaid count unmanaged end hosts per device unless `--hosts`;
  DOT, CSV, the links table and JSON always list every host. The tree uses
  ASCII when output is not a terminal or with `--ascii`. `~~` marks a
  logical link.
- The Linux `Mapper` runs `ip -j -d -s addr`, link speeds, `ip -j neigh`,
  `ip -j route`, `/proc/net/bonding`, `bridge -j fdb` and
  `lldpctl -f json0`. lldpd is optional: without it the host is placed
  from its MACs in the switches' FDB. lldpd's socket is root-only on most
  distributions, so nav runs `lldpctl` under sudo when the target sets
  `vars.sudo` or `become_credentials`; otherwise add the SSH user to the
  `_lldpd` group. When lldpd runs but nav cannot read it, `nav map` warns.
  A host that is a VM may hear nothing, since many hypervisor bridges do
  not forward LLDP frames.

### What nav discover does today

`nav discover` (step 10) runs the crawl below over inventory targets, then
saves the snapshot and prints proposals. With `--range` (step 12, below) a
sweep runs first and its hosts are crawl candidates like neighbours.

1. Round 0 maps the selected targets (all by default), plus swept hosts
   that are inventory targets or that a discovery credential opens.
2. The scope is `--scope`, else `discovery.networks.<network>.scope`, else
   the swept ranges plus the subnets the mapped devices have addresses on
   (IPv4 and global IPv6, at most /16 and /48, never loopback or
   link-local).
3. Each neighbour that no observation describes (by name, MAC or address)
   is sorted:
   - an **inventory target** (same name, or a neighbour address equal to
     the target's address) is mapped in the next round when the neighbour
     or the target's own address is in scope;
   - a device nav has a **module for** (RouterOS from the `MikroTik`
     platform or a RouterOS system description; Linux from a "Linux"
     system description that is not an access point or router) is mapped
     with the access profiles with `discover: true` that match it, then
     `discovery.credentials.<platform>` when that list exists, trying
     each entry in turn, and is otherwise a proposal;
   - **anything else** (Ruckus APs, printers) stays on the map only and is
     listed as "no module for".
   Neighbours in `discovery.ignore` are never contacted or proposed, and
   ones with no address in scope are counted and left alone.
4. Rounds repeat up to `--depth` (default 3, or the network's `depth`).

Proposals carry `groups: [discovered]` and labels `discovered.by` (the
target that heard it), `discovered.at` (local date) and `site` (the
network, unless it is `default`). A device mapped with a discovery
credential is proposed with that login (user, transport, credentials);
otherwise credentials are left empty with a commented placeholder, which
answers open question 1 the cautious way for devices nav never logged in
to.

`--write` shows the lines it will add, asks (`--yes` skips it) and appends
them to the `targets:` list as text, at the list's indentation, before the
next top-level key, so every other byte of the file, comments and
alignment included, stays as it was. The result is parsed before it is
written; a flow-style `targets: [...]` is refused. A target already in the
inventory is never modified, and a second run proposes nothing it already
added. Re-running with an inventory that has the devices maps them as
ordinary targets.

The run also prints a one-line summary of the topology checks on the new
snapshot; `nav map check` lists them.

### What the sweep does today

`nav scan <range|auto>...` runs the sweep alone and prints each host's
address, MAC, name, platform, open ports, how it was seen and why nav
guesses what it is (`-o json` gives everything it answered). `nav discover
--range ...` (or `discovery.networks.<name>.ranges`) runs the same sweep
before the crawl. Neither needs an inventory, privileges or credentials.

- **Ranges:** a CIDR (network and broadcast left out), a dash range
  (`10.0.10.1-50` or `10.0.10.1-10.0.10.50`), an address, `auto:<interface>`
  for one interface's subnets, or `auto`: the IPv4 subnet of every
  interface that is up (each subnet once), leaving out loopback,
  link-local, point-to-point (VPN) links and /31-/32. IPv4 only; nothing
  wider than a /16. More than 4096 addresses ask first (`--yes` skips).
  `discovery.ignore` is never probed, and with `--scope` (or the
  network's `scope`) only addresses inside it are.
- **Liveness:** TCP connects, paced by the timing profile's rate
  (cautious 50, balanced 200, aggressive 1000 new probes a second) and
  concurrency, each bounded by its timeout. The first three ports of
  `--ports` (default 22, 80, 443) go to every address; a refused
  connection proves a host up as well as an open one. Then the OS ARP
  table is read (Linux `/proc/net/arp`, macOS/BSD `arp -an`, Windows
  `arp -a`; incomplete, broadcast and multicast entries left out), which
  catches hosts that answered nothing but ARP. Silent addresses that share
  a /24 with live ones get `retries` more connects on the first port, with
  the ARP table read again after. Only hosts that are up get the rest of
  the ports (8291, 8728, 8729, 445, 3389, 6443, 10250). `--icmp` adds one
  echo per address over an unprivileged ICMP socket (macOS, Linux with
  `net.ipv4.ping_group_range`); where the OS refuses it, nav warns and
  goes on.
- **Identify**, on live hosts, each reply size-capped and time-limited:
  the SSH greeting (read on port 22 and on ports that are not well
  known); unless `--no-identify`, `GET /` on port 80 for the `Server`
  header and title (or just the status, `HTTP 401`), the TLS certificate
  name on 443 (nothing is trusted or sent), and reverse DNS.
- **SNMP:** one v2c GET of sysDescr, sysObjectID, sysName and sysServices
  per live host, trying each community from `--snmp` and
  `discovery.credentials.snmp` in turn until one answers. With neither,
  no SNMP is sent. Communities are resolved before the sweep, so a
  `password` prompt comes first.
- **MNDP:** nav binds UDP 5678 for the length of the sweep (at least 3
  seconds) and sends the four-byte refresh request to each local subnet's
  broadcast address, which asks RouterOS to announce now. Announcements
  join hosts by address, MAC, or identity and board (one device announces
  on every interface); a device heard from outside the ranges is listed
  with `in_range: false` and was not probed. If the port is busy (Winbox),
  nav warns and finds MikroTiks by probes. `--no-mndp` turns it off.
- **Classify**, strongest sign first: RouterOS (MNDP, `ROSSSH` greeting,
  a RouterOS sysDescr or MikroTik's sysObjectID, Winbox open); Linux (a
  net-snmp agent with a Linux sysDescr, or an OpenSSH greeting without
  SMB/RDP and not FreeBSD); a generic SNMP switch or router (sysServices
  says it bridges or routes: `platform: snmp`); anything else is unknown
  and stays on the map only. The default gateway is a router; this
  machine is marked and never proposed.

In `nav discover`, swept hosts become candidates next to the LLDP/CDP/MNDP
neighbours (one candidate per device, merged by MAC, address or name). A
RouterOS or Linux candidate is mapped with `discovery.credentials.<platform>`;
an SNMP switch with the community that answered the probe, and a RouterOS
switch falls back to it when its own credentials fail. A Linux or RouterOS
host found on a port other than 22 is proposed with that port. Swept hosts
go on the map with `sweep` evidence; one that no switch places hangs off
the default gateway with an `assumed` link when it is on the gateway's
local subnet, and the gateway is the root when no managed device's default
route names one.

**No inventory.** With no `navigator.yaml` (and no `-i` or
`NAVIGATOR_INVENTORY`) and no `--range`, `nav discover` sweeps this
machine's subnet when it is on only one (two interfaces on the same subnet,
wired and Wi-Fi, count once), says so on stderr, and does not map
localhost. On more than one network it does not guess: it lists each
subnet with the `--range <cidr>` or `--range auto:<interface>` that picks
it, and stops. `--range auto` sweeps them all.
`--write` then starts a new file from a template that lists every option
nav understands with the unused ones commented out: defaults, a reference
block of every target field and module var, the proposals as targets, and
a `discovery` network whose scope is what was swept, with `ranges`,
`timing`, `credentials` (including `snmp`) and `ignore` commented out. It
is shown and asked about like any `--write`.

On macOS the ARP table can read back empty for a program the system has not
granted Local Network access; nav then warns that hosts lack MACs (MNDP
still gives MikroTik MACs).

## Data sources

### Sweep (no credentials)

`pkg/discovery` scans ranges the user names (`10.0.10.0/24`,
`10.0.10.1-50`, a single IP, or `auto` for the subnet of each local
interface).

- **Liveness:** TCP connect to a short list of common ports (22, 80, 443,
  8291 Winbox, 8728/8729 RouterOS API, 161 is UDP and skipped, 445, 3389,
  6443 Kubernetes, 10250 kubelet). A `refused` reply also proves the host is
  up. ICMP echo is used where it works without privileges (Linux with
  `net.ipv4.ping_group_range`, macOS unprivileged ICMP); on Windows and
  elsewhere nav falls back to TCP only. No raw sockets, no admin rights.
- **Neighbour table:** after the probes, read the controller's ARP/NDP
  table, which holds MACs for every host on the attached subnet that
  answered anything:
  - Linux: `/proc/net/arp` and `ip -j neigh`
  - macOS: `arp -an`
  - Windows: `Get-NetNeighbor` (PowerShell) with `arp -a` as fallback
- **Identify:** for live hosts only, each bounded by a size cap and timeout:
  SSH greeting (`SSH-2.0-ROSSSH` means RouterOS), HTTP title and `Server`,
  TLS certificate subject and SANs, reverse DNS, mDNS service types, and the
  OUI vendor from an embedded, compressed snapshot of the IEEE registry
  (refreshed by `nav oui update`; the IEEE data is not Meshwork's).
- **MNDP listen:** listen on UDP 5678 for the length of the scan. RouterOS
  devices broadcast their identity, MAC, version, board and interface name,
  so a laptop on the same L2 segment finds every MikroTik there, even ones
  with no IP address in the scanned range.
- **SNMP probe** (built, v2c): if the user supplies a community
  reference (`--snmp` or `discovery.credentials.snmp`), `sysDescr`/`sysObjectID`/`sysName` for each live
  host on UDP 161.

Timing profiles set probe concurrency, per-probe timeout and retries:

| Profile | Concurrency | TCP timeout | Retries | Use |
|---------|-------------|-------------|---------|-----|
| `cautious` | 32 | 1.5s | 2 | Production, slow WAN links |
| `balanced` (default) | 128 | 800ms | 1 | Most LANs |
| `aggressive` | 512 | 300ms | 0 | Labs |

Timeouts adapt per host after the first reply (a multiple of measured RTT,
bounded by the profile), so a far site does not lose hosts to a short fixed
timeout. Hosts that missed every probe but share a /24 with live ones get
one more pass, since a fast scan can finish before the OS resolves ARP.

### MikroTik RouterOS (first)

The MikroTik module implements `Mapper` over the RouterOS v7 REST API, with
the same commands over SSH (`print detail terse` or `as-value`) for v6.
Everything is read-only `GET`.

| REST path | Feeds |
|-----------|-------|
| `/rest/system/identity`, `/system/resource`, `/system/routerboard` | Device name, model, serial, version |
| `/rest/interface` | Interfaces, MAC, MTU/L2MTU, running, type |
| `/rest/interface/ethernet` (+ `/interface ethernet monitor <running ports> once` over SSH on v7) | Speed, duplex, auto-negotiation. `monitor` over REST is a POST, which nav never sends, so REST targets have no negotiated speed |
| `/rest/interface/bonding` | LAG members |
| `/rest/interface/bridge`, `/interface/bridge/port` | Bridge membership, PVID, STP role and state |
| `/rest/interface/bridge/vlan` | Tagged and untagged ports per VLAN |
| `/rest/interface/bridge/host` | FDB: MAC, VID, on-interface, local flag |
| `/rest/interface/vlan` | L3 VLAN interfaces |
| `/rest/ip/neighbor` | Neighbours: interface, address, MAC, identity, platform, version, board, remote interface name, `discovered-by` (MNDP, LLDP, CDP) |
| `/rest/ip/neighbor/discovery-settings` | Which protocols and interface list are enabled (reported as a check) |
| `/rest/ip/address`, `/ip/arp`, `/ip/route` | Addresses, ARP, default route and connected subnets |
| `/rest/interface/ethernet/poe` | PoE out status, when present |
| `/rest/interface/wifi/registration-table` (or `wireless/…`) | Wireless clients as `wireless` links |

RouterOS is a good first target because one device gives all three neighbour
protocols in one table, the FDB with VLAN IDs, and its own bridge VLAN table,
which is exactly what link pairing and mismatch checks need. RouterOS
specifics handled from the start:

- `discovered-by` can list several protocols for one neighbour. They are one
  observation with several methods, not several neighbours.
- Not every neighbour entry carries the remote interface name (it depends on
  the protocol and the remote device). When it is missing the link is
  `reported`, not `confirmed`, until the other end is read.
- `bridge/host` entries with `local=true` are the switch's own MACs and feed
  device identity, not FDB inference.
- Hardware-offloaded bridges on CRS3xx/CRS5xx report the same FDB as the
  switch chip; nav uses the bridge view only.
- Default `192.168.88.0/24` subnets on many sites are why network identity
  uses the gateway MAC, not the subnet.
- A check warns when neighbour discovery is enabled on WAN-facing interfaces,
  since MNDP and LLDP leak identity and version there.

### Linux

The Linux module implements `Mapper` with `ip -j link`, `ip -j addr`,
`ip -j neigh`, `ip -j route`, `bridge -j fdb` and `bridge -j vlan` where
present, `/sys/class/net/*/bonding` for bonds, and `lldpctl -f json` when
`lldpd` runs. A Linux host with lldpd becomes a fully `confirmed` endpoint;
without it, it is matched to a switch port through FDB.

### Kubernetes

The Kubernetes module adds nodes as devices (role `k8s-node`) with their
`InternalIP` and `ExternalIP`, and links each to the Linux target or swept
host with the same address. Pod and service networking (CNI overlays) is out
of scope for this design.

### SNMP

`pkg/transport/snmp` wraps `github.com/gosnmp/gosnmp` (BSD-2-Clause, so
fine for MIT) behind an interface that offers only GET and WALK. The generic
`modules/snmp` module implements `Collector`, `Checker`, `Mapper` and
`Discoverer` for any switch target with `transport: snmp` (or
`platform: snmp`, which implies it), whatever its platform, reading by
standard MIB:

| MIB | Data |
|-----|------|
| SNMPv2-MIB `system` | sysName, sysDescr, sysObjectID, sysUpTime |
| IF-MIB `ifTable`, `ifXTable` | Names, aliases, MAC, speed, oper status, counters |
| LLDP-MIB (`1.0.8802.1.1.2`), LLDP-V2-MIB | Neighbours, chassis ID, port ID, mgmt address |
| CISCO-CDP-MIB `cdpCacheTable` | CDP neighbours |
| BRIDGE-MIB `dot1dTpFdbTable`, `dot1dBasePortTable`, `dot1dStpPortTable` | FDB, bridge port to ifIndex, STP state |
| Q-BRIDGE-MIB `dot1qTpFdbTable`, `dot1qVlanStaticTable`, `dot1qPvid` | VLAN-aware FDB, VLAN membership, native VLAN |
| IP-MIB `ipNetToPhysicalTable` (with `ipNetToMediaTable` fallback) | ARP |
| IP-MIB `ipAddrTable`, `ipAddressTable` | IPv4 and IPv6 addresses |
| IP-FORWARD-MIB `inetCidrRouteTable` (with `ipCidrRouteTable` fallback) | Routes, capped by `max_routes` |
| IF-MIB `ifStackTable`, IEEE8023-LAG-MIB `dot3adAggPortTable` | LAG members, LACP partner and state |
| BGP4-MIB `bgpPeerTable`, OSPF-MIB | BGP peers, OSPF areas, interfaces and neighbours |
| ENTITY-MIB, ENTITY-SENSOR-MIB, HOST-RESOURCES-MIB | Model, serial, sensors, CPU, memory, storage |
| MIKROTIK-MIB | Serial, firmware, health gauges (RouterOS only) |

Tables an agent lacks cost one request: when a table's first column is
empty the rest are not asked for. Requests go one at a time, and each
column stops at `vars.snmp_max_rows` (default 50000). Polling switch1 (a
CRS328) reads about 1400 variables in two seconds.

RouterOS has no Q-BRIDGE VLAN tables, only `dot1qPvid`, so on RouterOS the
VLAN list comes from port PVIDs (untagged membership only). It sends LLDP
chassis and port IDs as text MACs, which the parser accepts as well as raw
octets.

v1, v2c and v3 (noAuthNoPriv, authNoPriv, authPriv with MD5, SHA-1 or SHA-2
auth and DES or AES privacy) are supported. Community strings and v3
passwords are credential references like everything else
(`keyring:snmp-site-a`, `env:<VAR>`, or `password` to prompt), never in the
inventory, and SNMP targets never inherit `defaults.credentials`, so an SSH
password can never go out as a clear-text community. Settings are target
vars: `snmp_version`, `snmp_user`, `snmp_security_level`,
`snmp_auth_protocol`, `snmp_priv_protocol`, `snmp_priv_credentials`,
`snmp_context`, `snmp_transport` (udp or tcp), `snmp_timeout`,
`snmp_retries` and `snmp_max_repetitions`.

## Crawl

`nav discover` starts from seeds and follows neighbours:

1. Seeds are inventory targets selected with the usual flags (`-t`, `-g`,
   `-l`) and/or ranges (`--range 10.0.10.0/24`).
2. Each managed seed runs its module's `Mapper`. Ranges run the sweep.
3. Each neighbour with a management address inside `--scope` (required for
   crawl; defaults to the seed ranges, or to the seeds' connected subnets) is
   a candidate. If it matches an inventory target it is mapped with that
   target's credentials. If it is not in the inventory, nav tries the
   credential references listed in `discovery.credentials` (see below) for
   its detected platform, and otherwise records it as unmanaged.
4. Repeat to `--depth` (default 3) or until no new devices appear.

Scope is a hard boundary: nav never sends a packet to an address outside it,
and says how many neighbours it skipped because they were out of scope.

## Feeding the inventory

Discovery results reach `navigator.yaml` only through `nav discover --write`,
which shows a diff first (like `plan`) and asks for confirmation unless
`--yes` is given.

- Only devices with a platform nav has a module for become proposals:
  RouterOS (`kind: switch`, `platform: routeros`), Linux over SSH
  (`kind: host`, `platform: linux`), Kubernetes API endpoints
  (`kind: cluster`, needs a kubeconfig context so it is suggested, not
  written). Everything else stays in the snapshot and the map only.
- A proposal matches existing targets by address, MAC, serial and name, so
  re-running discovery never duplicates a target. An existing target is
  never modified, except that `--update-labels` may add missing
  `discovered.*` labels.
- New targets get `groups: [discovered]` plus labels
  `discovered.by=<seed>`, `discovered.at=<date>`, and `site=<network name>`
  when the network has one. Credentials are set to the reference that
  worked during crawl, or left empty.
- The file is read with `yaml.v3` nodes only to find where the targets
  list ends; the new entries are inserted there as text, so comments,
  order and alignment in the rest of the file survive byte for byte.
- Not built yet: Kubernetes suggestions, `--update-labels`, and matching by
  serial or MAC for targets that were not mapped in the same run (a mapped
  target's MACs and serial already keep its neighbours from being proposed).

Optional discovery settings in the inventory (`scope`, `depth`, `ranges`
and `timing` per network, `credentials`, `ignore`):

```yaml
discovery:
  networks:
    site-a:                # nav discover --network site-a
      scope: [10.0.0.0/16]
      depth: 2
      ranges: [10.0.10.0/24, 10.0.20.0/24]      # swept first; auto = local subnets
      timing: cautious                          # cautious, balanced, aggressive
  credentials:            # tried in order for unknown devices during crawl
    routeros: [access:routeros, keyring:mikrotik-ro]
    linux: [agent, {user: ops, credentials: "file:~/.ssh/ops"}]
    snmp: [keyring:snmp-ro]   # v2c communities for the sweep probe and SNMP mapping
  ignore:
    - 10.0.10.250         # a printer that hates port scans
```

A `credentials` entry is a credential reference, `access:<name>` for an
access profile, or a mapping with `user`, `credentials` and `transport`;
what an entry leaves out comes from the access profiles that match the
device, then the inventory `defaults`. Access profiles with
`discover: true` (see the access profiles section of
[design.md](design.md)) are tried before these entries, so a site that
sets its logins once in `access:` needs no `discovery.credentials`.

## Snapshots and history

Each scan is saved as JSON (schema `nav.topology/v1`) under the user state
directory: `~/.local/state/navigator/scans/<network>/<timestamp>.json` on
Linux and macOS (respecting `XDG_STATE_HOME`), and
`%LocalAppData%\navigator\scans\...` on Windows. `nav map` reads the latest
snapshot by default, so drawing a map does not rescan.

`nav map diff [--since <time|snapshot>]` lists devices that appeared or
disappeared, links that moved port, and devices whose IP changed. A device
counts as new only in the first snapshot that saw it. This reuses the
baseline and drift engine from design.md.

## CLI

```
nav scan <range|auto>... [--ports live|top|all|<list>] [--timing cautious|balanced|aggressive]
                         [--identify] [--snmp <cred-ref>] [--network <name>]
    Unauthenticated sweep. Prints hosts (IP, MAC, vendor, name, open ports, guess).

nav discover [-t/-g/-l seeds] [--range <cidr>]... [--scope <cidr>]... [--depth N]
             [--write [--yes]] [--network <name>]
    Map managed seeds, crawl neighbours, sweep ranges, save a snapshot,
    print proposals. --write merges proposals into navigator.yaml.

nav map [--network <name>] [--snapshot <id>] [--rescan] [--root <device>]
        [--view all|infra|l2|l3] [--vlan <id>] [-o text|table|json|yaml|dot|mermaid|csv]
    Render a snapshot.

nav map links   [...]   Connections table: device, port, peer, peer port, VLANs, speed, confidence
nav map diff    [...]   Changes between snapshots
nav map check   [...]   Topology checks (also run by `nav check` when a snapshot exists)
nav oui update          Refresh the embedded vendor database into the state dir
```

`nav map` with `--rescan` runs `discover` with the network's saved settings
first. All commands take the global `-o`, `--concurrency` and `--timeout`
flags, and `check` keeps the exit code 2 rule.

### Output formats

**Text** (default for a terminal): a tree from the root (the gateway, or
`--root`), ports in brackets, confidence marks, unmanaged segments grouped.

```
gw-01 (RB5009, RouterOS 7.16)  10.0.10.1
├─ [sfp-sfpplus1] ══ [sfp-sfpplus1] sw-core (CRS326, 7.16)      confirmed lldp,mndp
│  ├─ [ether1-2 bond0] ══ [eno1,eno2] k8s-node-1 (Linux)       confirmed lldp
│  ├─ [ether5] ── [sfp1] sw-rack2 (CRS309, 7.15)               reported  mndp
│  │  └─ [ether3] ·· ap-lobby 10.0.10.41 (Ubiquiti)            inferred  fdb
│  └─ [ether9] ·· unmanaged segment (4 hosts)                   inferred  fdb
│     ├─ 10.0.10.60 printer-2f (HP)
│     └─ …
└─ ?? 10.0.10.87 linux-test (Linux)                             assumed   arp
```

`══` LAG, `──` physical, `··` inferred, `??` assumed. With `--no-color` or
when piped, marks fall back to ASCII (`==`, `--`, `..`, `??`).

**JSON / YAML:** the `Snapshot` struct above, stable and versioned by
`schema`, for scripts and for other tools to draw their own maps.

**DOT (Graphviz):**

```dot
graph "site-a" {
  graph [rankdir=LR, overlap=false, splines=true];
  node  [shape=box, style=rounded, fontname="Helvetica"];
  "gw-01"   [label="gw-01\nRB5009 · 10.0.10.1", shape=box3d];
  "sw-core" [label="sw-core\nCRS326"];
  "gw-01" -- "sw-core" [taillabel="sfp-sfpplus1", headlabel="sfp-sfpplus1"];
  "sw-core" -- "sw-rack2" [taillabel="ether5", headlabel="sfp1", color=gray40];
  "sw-rack2" -- "ap-lobby" [taillabel="ether3", style=dotted];
  "gw-01" -- "linux-test" [style=dashed, label="?"];
  subgraph cluster_unmanaged_ether9 { label="unmanaged (sw-core ether9)"; ... }
}
```

`nav map -o dot | dot -Tsvg > site-a.svg` gives an SVG. nav does not depend
on Graphviz; it only writes DOT. Roles map to shapes (router `box3d`, switch
`box`, host `ellipse`, k8s node `component`), LAGs get `penwidth=3`, and
`--view l2 --vlan 20` keeps only links carrying VLAN 20.

**Mermaid:** `flowchart LR` with `---` for confirmed and reported links,
`-.-` for inferred and assumed, and port names as edge labels. It renders in
GitHub, GitLab and most Markdown viewers, so a map can go straight into a
runbook or a PR.

```mermaid
flowchart LR
  gw01["gw-01<br/>RB5009"] ---|"sfp-sfpplus1 ⇄ sfp-sfpplus1"| swcore["sw-core<br/>CRS326"]
  swcore ---|"ether5 ⇄ sfp1"| swrack2["sw-rack2"]
  swrack2 -.-|"ether3"| aplobby(["ap-lobby"])
  gw01 -.-|"?"| linuxtest(["linux-test"])
```

**CSV:** `nav map links -o csv`: one row per link with both ends, VLANs,
speed, PoE and confidence, plus "path to gateway" for each host, in the
spirit of Meshwork's connections export. Unknown fields are empty.

Large networks: text and Mermaid collapse unmanaged segments and hosts by
default (`--hosts` expands them); DOT always includes everything.

## Topology checks

Analysis results are ordinary `CheckResult`s with IDs under `topology.*`, so
they show up in `nav check`, reports and the TUI with no special case.

| ID | Fails when |
|----|-----------|
| `topology.loop` | A switch hears its own LLDP/MNDP on another of its ports, or learns one of its own MACs on a port, and STP is not blocking one of them |
| `topology.native-vlan-mismatch` | The two ends of a link have different PVID/native VLAN |
| `topology.vlan-mismatch` | A VLAN is tagged on one end of a trunk and missing on the other |
| `topology.duplex-mismatch`, `topology.speed-mismatch` | Ends disagree |
| `topology.mtu-mismatch` | MTU/L2MTU differs across a link |
| `topology.one-sided-neighbor` | (warn) A managed device sees a managed neighbour that does not see it back |
| `topology.lag-incomplete` | (warn) Some LAG members are down or land on different peers |
| `topology.new-device` | (warn, opt in) A device appeared since the previous snapshot |
| `topology.host-vlan-mismatch` | A managed server tags a VLAN (a VLAN interface on the NIC, its bond or bridge) that its switch port does not carry tagged, or carries as the port's native VLAN (warn when the link is inferred from the MAC table) |
| `topology.host-mtu-mismatch` | (warn) A server's MTU is above the MTU of the switch port the MAC table places it on |
| `topology.duplicate-ip` | (warn) An address is configured on one device and answers ARP from another's MAC, or ARP tables disagree on its MAC |
| `mikrotik.discovery-on-wan` | (warn) Neighbour discovery is enabled on a WAN interface list (built as a module check) |

A value that is not known on both ends is never reported as a mismatch.

How they work today (`pkg/topology/check.go`):

- Every check reports at least one result: its problems, else one `pass`
  for the whole map, else one `skip` saying nothing could be compared.
  Results about the whole map have target `map:<network>`.
- Link checks compare the two ends of `confirmed` and `reported` physical
  and LAG links whose ends nav both read. FDB-inferred links are left out,
  since they can cross a hypervisor bridge or an unmanaged switch whose
  ports nav cannot see.
- `topology.loop` fails on a self link (Build keeps a device that hears its
  own LLDP/MNDP/CDP, or learns its own MAC dynamically on a port, as
  `self_links` in the snapshot instead of drawing it), unless that port's
  STP state is blocking. It also finds rings: links that are not bridges of
  the graph (Tarjan), which includes two non-LAG links between the same
  pair. A ring passes when a port on it blocks (STP `blocking`, an
  alternate or backup role, or `disabled`), fails when every port is known
  and none blocks (forwarding, or `off` when the bridge runs no STP), and
  warns when some STP state is unknown.
- `topology.native-vlan-mismatch` compares PVIDs, skipping ports that admit
  tagged frames only (RouterOS `frame-types=admit-only-vlan-tagged`), whose
  PVID carries nothing.
- `topology.vlan-mismatch` compares the VLANs each end tags on the port
  (or the LAG interface). A device whose VLAN table has no tagged port at
  all, such as RouterOS read over SNMP (PVIDs only), is not judged.
- Speed and duplex are compared per port and per LAG member pair; MTU on
  ports and LAG interfaces. L2MTU is not compared: it is a hardware limit
  that differs between models without being a misconfiguration.
- `topology.one-sided-neighbor` warns on a `reported` link between two
  managed devices.
- `topology.lag-incomplete` warns about a LAG member that is down or not
  aggregated (LACP), members that see different LACP partners, and LAG
  members whose links land on different devices. The per-device
  `*.bonds` checks overlap on the first two; this one also sees across
  devices.
- `topology.new-device` runs with `nav map check --new-devices` and compares
  with the previous saved snapshot (matched by ID or any MAC).
- `topology.host-vlan-mismatch` and `topology.host-mtu-mismatch` join a
  managed Linux server (role host) with the managed switch or router port
  it plugs into: by LLDP (`confirmed`/`reported`, failing) or, for a server
  without lldpd, by the switch FDB placing the server's MAC alone on an
  edge port (`inferred`, warning only, since an unmanaged switch may sit
  between). The VLANs the server tags are its VLAN interfaces on that NIC,
  on the bond the NIC belongs to, or on the bridge it is a port of; the
  switch must list the port as tagged for each. MTU is judged here only on
  inferred links, against the port's MTU (L2 MTU adds room for the
  Ethernet and VLAN headers, so it is not compared), since
  `topology.mtu-mismatch` already covers the discovery links.
- `topology.duplicate-ip` reads every observation's own addresses and ARP
  table (`address_conflicts` in the snapshot). An address needs ARP
  evidence to conflict: two devices that merely both have it configured
  (Docker's 172.17.0.1, a default 192.168.88.1 on separate networks) are
  not judged. Container, VM NAT and overlay interfaces (docker0,
  br-<12 hex>, cni*, virbr*, veth*...) and VRRP/HSRP virtual MACs are left
  out. A stale ARP entry after an address moved, or proxy ARP, also shows
  as a conflict, so it warns.
- `nav check` adds the checks from the network's latest snapshot
  (`--network`, default `default`; `--no-topology` or `-m` leave them
  out). With a target selection only results about the selected targets
  are kept. Run `nav discover` (or `nav map --save`) to refresh it.

MikroTik ports report `stp_state` from the bridge port's role and
forwarding flag (`off` when the bridge's `protocol-mode` is `none`), SNMP
ports from BRIDGE-MIB `dot1dStpPortState`.

Reference topologies for these checks live in
`pkg/topology/testdata/reference/<name>/` (`observations.yaml` and the
expected `checks.golden`): a line, a ring with and without STP, a self
loop, a LAG with a member down and one split across switches, a trunk
whose ends disagree on everything, and a one-sided neighbour.

## TUI

`nav tui` has a **Map** view over the latest saved snapshot of each network:
the text tree, the links table and the topology findings, with the
equivalent `nav map` command shown. Later it grows into:

- Left: the text tree above, navigable, collapsible, filterable by VLAN,
  role and confidence.
- Right: the selected device or link with its interfaces, neighbours,
  evidence and checks.
- Keys to jump to the inventory target, rescan, show the links table, and
  copy the equivalent CLI command (`nav map --root sw-core --vlan 20`).
- `e` exports the current view as DOT/Mermaid/SVG (SVG through `dot` if it
  is on `PATH`).

A free-form graph canvas in the terminal is not planned; the tree plus
detail pane is easier to read at a terminal's resolution.

## Safety and etiquette

- Read-only everywhere. No SNMP set, no REST `PUT/POST/PATCH`, no config
  commands over SSH.
- `nav scan` and `nav discover` print the ranges and probe count and ask for
  confirmation for more than 4096 addresses unless `--yes` is given.
- Scope is a hard boundary for crawl; `discovery.ignore` is honoured by
  every source.
- No privileged operations: no raw sockets, no promiscuous capture, nothing
  that needs `sudo` or Administrator. Optional ICMP is used only where the OS
  allows it unprivileged.
- Every reply is size-capped and every probe time-limited.
- The OUI refresh is the only outbound call that is not to a scanned
  address, and it only happens on `nav oui update`.

## Cross-platform notes

- Neighbour table, default gateway and local interface discovery each have
  `_linux.go`, `_darwin.go` and `_windows.go` implementations, with fixture
  tests of each command's output.
- MNDP needs to bind UDP 5678 with `SO_REUSEADDR`; if the port is busy (for
  example Winbox is running), nav says so and skips MNDP.
- Windows Firewall may block the inbound MNDP and mDNS replies; nav reports
  "no replies, firewall may be blocking" rather than "no devices".
- All paths go through `os.UserHomeDir`, `os.UserCacheDir` and `filepath`.

## Testing

- RouterOS: recorded REST JSON for each path above in
  `modules/mikrotik/testdata/`, served by an `httptest` server, from at
  least a CRS3xx switch, a hEX/RB5009 router and a CHR.
- Linux: recorded `ip -j`, `bridge -j` and `lldpctl -f json` output through
  the fixture transport.
- `pkg/topology`: **reference topologies**, small directories of
  observations with the expected snapshot, links and checks as golden files:
  a line, a ring with STP, a ring without STP (loop), a LAG, a VLAN
  mismatch, an unmanaged switch between two managed ones, a duplicated
  `192.168.88.0/24` across two sites. Renderers have golden text, DOT and
  Mermaid output.
- Sweep: probes and parsers are unit tested against fixed outputs; a local
  TCP listener and a fake MNDP sender cover the live paths.
- Integration (build tag `integration`): a lab of three or more RouterOS CHR
  VMs with LLDP and MNDP enabled, plus the Linux test box.

## Dependencies

| Need | Candidate | License |
|------|-----------|---------|
| SNMP | `github.com/gosnmp/gosnmp` | BSD-2-Clause |
| ICMP | `golang.org/x/net/icmp` | BSD-3-Clause |
| mDNS | own minimal query using `golang.org/x/net/dns/dnsmessage` | BSD-3-Clause |
| OUI data | IEEE MA-L/MA-M/MA-S public registry, embedded compressed | IEEE public listing |
| MNDP | own decoder (simple TLV over UDP) | — |

All are compatible with MIT. No GPL dependency.

## Where this fits in the phase plan

The roadmap in design.md is built one step at a time. John agreed to this placement on 2026-11-28, and design.md's roadmap now matches it:

| Step | Change |
|------|--------|
| 8 MikroTik module | **Add** `Mapper` over REST/SSH (neighbours, interfaces, bridge ports and VLANs, FDB, ARP, addresses). It reuses the REST client built for facts and checks, and is needed for topology checks anyway. |
| 9 Kubernetes module | **Add** nodes as devices with addresses (small). |
| **10 (new) Topology and `nav map`** | `pkg/topology` model, merge and confidence; `Mapper` on Linux; snapshot store; `nav discover` over inventory targets (no sweep yet); `nav map` with text, JSON/YAML, DOT, Mermaid and CSV; topology checks. MikroTik-only networks are fully usable at the end of this step. |
| 11 Basic TUI | (was 10) Inventory and check views, plus the Map tree view. |
| **12 (new) Sweep** | `nav scan`, `nav discover --range`, OS neighbour tables on all three platforms, identify, OUI, MNDP listener. (Crawl with scope and `nav discover --write` were built in step 10, over neighbours that discovery protocols report.) |
| 13–15 | (were 11–13) Plan/apply, baselines and drift (adds `nav map diff`), packaging. |
| **Later** | LLDP-V2-MIB and vendor MIBs beyond MikroTik for the SNMP module; wireless links; TUI export; scheduled scans. |

This keeps the first map useful early, since a MikroTik network can be
mapped entirely from authenticated REST without any scanning, and puts the
riskier, more platform-specific sweep code after the TUI.

## Open questions

1. Should `nav discover --write` be allowed to add targets with credentials
   it found by trying `discovery.credentials`, or always leave credentials
   empty for a person to fill in? Built as "Feeding the inventory" says: the
   reference that worked is written (it is only a reference, never a
   secret), and devices nav never logged in to get an empty, commented
   placeholder. Easy to change if John prefers always empty.
2. Is a scan of the controller's own subnet (`nav scan auto`) acceptable as
   a default, or should a range always be explicit? Built as: `nav scan`
   always takes a range (`auto` must be typed); `nav discover` defaults to
   `auto` only when there is no inventory file and the machine is on a
   single subnet. John (2026-11-28): a range is necessary when the nav host
   is on two networks, so then nav lists the subnets and asks for
   `--range` (or `auto:<interface>`).
3. Do any sites need IPv6-only discovery in the first release? The model
   supports IPv6 addresses, but the sweep is IPv4 first.
