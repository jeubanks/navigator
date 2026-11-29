# Check reference

Every check nav runs, what a warning or failure means, and what usually
fixes it. Find a check by its ID (the `CHECK` column), for example with
your browser's search.

Status words: **fail** is broken now or about to break; **warn** is a risk
or a slow decline; **skip** means there was nothing to judge, or nav could
not read what it needed (the message says which). Thresholds named in
`code` are vars you can change in an access profile or on a target; see
the [inventory reference](inventory.md#module-vars).

- [Linux hosts](#linux-hosts)
- [Switches and routers (MikroTik and SNMP)](#switches-and-routers-mikrotik-and-snmp)
- [Routing and bonds](#routing-and-bonds)
- [Time sync](#time-sync)
- [Topology, across links](#topology-across-links)
- [Containers](#containers)
- [NFS and SMB](#nfs-and-smb)

## Linux hosts

### linux.load
**Warns** when the 5-minute load average per CPU is above
`load_warn_per_cpu` (2.0).
Find what is running (`top`, `ps -eo pid,stat,pcpu,cmd --sort=-pcpu`).
High load with idle CPUs usually means processes stuck in I/O wait (`D`
state), often on a slow disk or a hung network mount; see the NFS checks.

### linux.memory
**Warns** under `mem_warn_pct` (10%) of memory available, **fails** under
`mem_fail_pct` (5%). "Available" includes reclaimable cache, so this is
real pressure. Look for the biggest processes (`ps aux --sort=-rss`) and
recent OOM kills (`journalctl -k | grep -i oom`).

### linux.filesystems
**Warns** at `fs_warn_pct` (85%) of space or inodes used, **fails** at
`fs_fail_pct` (95%). Also warns when `/`, `/var`, `/home` or `/tmp` is
mounted read-only, which usually means the kernel remounted it after disk
errors (check `dmesg`). Clear space (`du -xh --max-depth=1 /var | sort -h`,
old logs, package caches, container images). Inodes running out means
many small files: look for runaway session, cache or mail directories.

### linux.services
**Warns** when systemd has failed units. `systemctl --failed` lists them;
`journalctl -u <unit> -b` shows why. If a unit is meant to be off,
`systemctl reset-failed <unit>` and disable it.

### linux.default-route
**Fails** when a default gateway is not on a subnet of its interface, is
one of the host's own addresses, sits on a down interface, or does not
answer ARP. **Warns** when there is no IPv4 default route (unless
`net_require_default_route: false`), when two default routes share the
lowest metric (traffic flips between them), and when a gateway answers
neither ARP nor ping. Check `ip route` and `ip neigh`; fix the gateway in
the NetworkManager profile or network config. Hosts that should have no
default route: set `net_require_default_route: false`.

### linux.addresses
**Fails** when one address is on two interfaces. **Warns** when subnets on
different interfaces overlap (within one VRF), which makes the routing
for that range ambiguous. Remove the duplicate address or fix the prefix
length.

### linux.links
**Fails** when an interface with addresses (or a bridge port) is up but
has no carrier: a cable, a switch port or a NIC problem. **Warns** when an
interface with addresses is administratively down, on half duplex, or on
a NIC linked slower than `net_min_speed_mbps` (1000). Check the cable and
the switch port; a 100M or half duplex link is usually a bad cable or a
forced speed on one end. Bond members are judged by `linux.bonds`.

### linux.mtu
**Fails** when a VLAN or other stacked interface, or a bridge, has a
larger MTU than the interface under it: big packets are dropped.
**Warns** when bond members or bridge ports disagree, or when an interface
differs from `net_expected_mtu` (off by default). Set the parent's MTU at
least as large as everything stacked on it.

### linux.if-errors
**Warns** when an interface's errors are over `if_error_warn_pct` (0.1%)
of its packets, or rose during the sample (`net_counter_sample_s`, 2s).
Drops are only judged when you set `if_drop_warn_pct`, because Linux
counts frames for protocols nothing listens to (LLDP, unknown VLANs) as
drops. Rising CRC or frame errors point at the cable, the optic or the
switch port; compare with the switch's `*.interface-errors`.

### linux.dns
**Fails** with no resolvers, when every resolver probed is unreachable,
or when `net_dns_test_name` does not resolve. **Warns** when some
resolvers do not answer or refuse, with more than three nameservers (libc
uses only three), with `.local` as a search domain (reserved for mDNS, so
unicast lookups there are unreliable), or with duplicate or conflicting
`domain`/`search` lines. Fix `/etc/resolv.conf` through whatever manages
it (NetworkManager, systemd-resolved, netplan), not by hand.

### linux.hostname
**Warns** when the host's FQDN does not resolve, or resolves only to
loopback. **Fails** when it resolves to an address the host does not have.
Kerberos, clustering and many agents need this right. Fix DNS or
`/etc/hosts`.

### linux.rp-filter
**Warns** on a multi-homed host (addresses in different subnets on several
interfaces) running strict reverse path filtering (`rp_filter=1`) without
policy routing. Replies that arrive on the "wrong" interface are dropped
silently. Set `net.ipv4.conf.<if>.rp_filter=2` (loose) or add policy
routing.

### linux.ip-forwarding
**Warns** when IP forwarding is on and nothing on the host explains it (a
routing daemon, container or VM networks, WireGuard), or when it differs
from `net_expect_forwarding`. A host that forwards by accident can route
between networks that should be apart.

### linux.nm-drift
**Warns** when NetworkManager runs but an interface was configured outside
it (state "connected (externally)"). That configuration disappears when
NetworkManager restarts or the host reboots. Put it in an `nmcli`
connection profile. Also warns on a device stuck connecting.

## Switches and routers (MikroTik and SNMP)

The `mikrotik.*` and `snmp.*` checks are the same idea for two ways of
reading a device.

### mikrotik.cpu, snmp.cpu
**Warns** at `cpu_warn_pct` (80%), **fails** at `cpu_fail_pct` (95%). On
RouterOS, `/tool profile` shows what is using it; frequent causes are
traffic hitting the CPU instead of the switch chip (bridge without
hardware offload, firewall on a bridge), and floods from a loop.

### mikrotik.memory, snmp.memory
**Warns** under `mem_warn_pct` (10%) free, **fails** under `mem_fail_pct`
(5%).

### mikrotik.storage, snmp.storage
**Warns** under `storage_warn_pct` (10%) free, **fails** under
`storage_fail_pct` (5%). On RouterOS, remove old backups, exports and
packages in `/file`. Small boards have only 16 MB, so a few backup files
fill them.

### mikrotik.health, snmp.health
**Warns** at `temp_warn_c` (70 °C), **fails** at `temp_fail_c` (85 °C),
and **fails** when a PSU or fan reports anything but ok. Check airflow,
fans and the room; replace a failed PSU.

### mikrotik.firmware, snmp.firmware
**Warns** when the RouterBOARD firmware is older than the one the
installed RouterOS ships. Run `/system routerboard upgrade` and reboot in
a maintenance window.

### mikrotik.interface-errors, snmp.interface-errors
**Warns** when an interface's errors are over `if_error_warn_pct` (0.1%)
of its packets since boot. Usually a cable, an optic or a duplex
mismatch; compare with the other end and with `topology.duplex-mismatch`.

### mikrotik.discovery-on-wan
**Warns** when MNDP, LLDP or CDP run on the WAN interface list, where they
announce the device's identity and version to the internet. Restrict
them: `/ip neighbor discovery-settings set discover-interface-list=LAN`.

### mikrotik.loop
**Fails** when the device hears itself as a neighbour, or learns one of
its own MAC addresses on a port as if it were a remote host. That is a
layer 2 loop, or a cable plugged back into the same switch. Find the port
in the message, check spanning tree (`/interface bridge port print`) and
the cabling. See also `topology.loop`.

## Routing and bonds

These come from `linux.*`, `mikrotik.*` and `snmp.*` alike.

### \*.bgp
**Fails** when an enabled BGP peer's session is not Established. Check
the peer address, AS numbers, any MD5 password, and that TCP 179 gets
through. Skips when no BGP is configured.

### \*.ospf
**Fails** when an OSPF neighbour is not Full. Two DROthers on a broadcast
network stay in 2-Way by design, so that passes. Stuck in ExStart or
Exchange is nearly always an MTU mismatch; stuck in Init means hellos
only flow one way. Check area, hello/dead timers, network type and MTU.

### \*.bonds
For LACP bonds, **fails** when no member is aggregated or fewer than
`min-links` are, and **warns** when a member is down, not aggregated, or
sees a different LACP partner (the members land on different switches
without MLAG). Other bond modes warn on a down member and fail when all
are down. Check cabling and that the switch side is configured as one LAG.

## Time sync

See [Time sync](../guides/time-sync.md) for how nav measures clocks.

### linux.ntp, mikrotik.ntp, snmp.ntp
**Fails** when no NTP client runs, it is turned off, or it is not
synchronized (stratum 16, chrony following its own local clock, or a
RouterOS v6 client whose last update is older than four poll intervals, or
an hour). **Warns** or **fails** on the client's offset (`ntp_offset_warn_ms` 100,
`ntp_offset_fail_ms` 1000; the offset is the device minus its server,
positive when the device is ahead, whatever the daemon), warns on a stratum above `ntp_max_stratum`
(off by default), and when two NTP daemons run at once. On RouterOS:
`/system ntp client set enabled=yes servers=<ip>`. On Linux: enable
`chronyd` and point it at the site's servers. **Warns** when a client runs
but nav could not read whether it is synchronized (`chronyc` refused,
`timedatectl` unreachable), naming what failed.

### linux.ntp-sources, mikrotik.ntp-sources, snmp.ntp-sources
**Fails** when no time source is configured or none is reachable.
**Warns** when some are unreachable, a source is a falseticker (its time
disagrees with the others), or fewer than `ntp_min_sources` (1) are
reachable. Check UDP 123 to the server and that the server is up.
Skips when the sources could not be read.

### linux.ntp-servers, mikrotik.ntp-servers, snmp.ntp-servers
Only with `ntp_servers` set. **Fails** when the device uses none of the
expected servers, **warns** when one is missing or another is configured.

### ntp.skew
**Warns** when a device's clock is more than `ntp_skew_warn_ms` (500) from
the others, **fails** beyond `ntp_skew_fail_ms` (2000), after allowing for
nav's measurement error. Fix its NTP client first; then check the timezone
is not being mistaken for an offset (clocks are compared in UTC).

### ntp.controller-clock
**Warns** when your own laptop's clock is off from the synchronized
targets. Fix your laptop's time; nav compares devices with each other, so
other results are still right.

### ntp.source-mismatch
**Warns** when devices follow different sets of time sources. A device
that syncs from another target counts as following that target's
sources. Point everything at the same servers.

### ntp.source-reachability
**Warns** when a time server answers none of the devices that use it
(down, or blocked near it), or answers some and not others (a routing or
firewall difference).

## Topology, across links

These come from the saved map (`nav discover`, `nav map --save`) and show
as target `map:<network>`. A value nav does not know on both ends is never
reported. Links inferred from MAC tables are left out of the link
comparisons, since they may cross an unmanaged switch.

### topology.loop
**Fails** on a layer 2 loop that spanning tree does not block: a device
hearing itself, its own MAC learned on a port, or a ring of links with no
blocking port. **Warns** when nav cannot tell whether some port in a ring
blocks. Make sure STP (or RSTP/MSTP) runs on every bridge, or remove the
extra link.

### topology.native-vlan-mismatch
**Fails** when the two ends of a link have a different native VLAN
(PVID). Untagged traffic leaks from one VLAN into another. Set the same
PVID on both ends.

### topology.vlan-mismatch
**Fails** when a VLAN is tagged on one end of a trunk and not on the
other. Traffic on that VLAN is dropped across the link. Add the VLAN to
both ends' tagged lists (or remove it from both).

### topology.speed-mismatch, topology.duplex-mismatch
**Fail** when the two ends of a link disagree. A duplex mismatch shows up
as late collisions, CRC errors and terrible throughput. Set both ends to
auto-negotiate, or force both the same.

### topology.mtu-mismatch
**Fails** when the MTU differs across a link. Large frames are dropped in
one direction. Set the same MTU on both ends. (L2MTU is a hardware limit
and is not compared.)

### topology.one-sided-neighbor
**Warns** when a managed device sees a managed neighbour that does not see
it back. Usually discovery (LLDP/MNDP/CDP) is off on one side, or filtered.

### topology.lag-incomplete
**Warns** about LAG members that are down or not aggregated, members
whose LACP partners differ, or members that land on different devices.
Check the cabling and the LAG config on both ends.

### topology.new-device
Only with `nav map check --new-devices`. **Warns** about each device the
previous snapshot did not have. Useful after a site visit or as a rogue
device alarm.

### topology.host-vlan-mismatch
**Fails** when a Linux server tags a VLAN (a VLAN interface on its NIC,
bond or bridge) that its switch port does not carry tagged, or carries as
the native VLAN. **Warns** instead when the link is only inferred from the
MAC table. Add the VLAN to the switch port.

### topology.host-mtu-mismatch
**Warns** when a server's MTU is above its switch port's, on a link known
from the MAC table. Jumbo frames from the server are dropped.

### topology.duplicate-ip
**Warns** when an address answers ARP from two different MACs, or ARP
tables disagree about its MAC. That is a duplicate address, a stale ARP
entry after an address moved, or proxy ARP. Find both MACs in the message
and check which device should own the address. VRRP/HSRP virtual MACs and
container bridges are left out on purpose.

## Containers

See [Containers](../guides/containers.md). Container names read
`<runtime>/<name>`.

### container.runtime
**Fails** when a runtime is installed but not running. **Warns** when a
runtime could not be read (permissions, socket forwarding off). Start the
daemon, or give the login user access (the `docker` group or sudo).

### container.state
**Fails** when a container is dead, or exited and its restart policy gave
up. **Warns** when a container with a restart policy is stopped, or one
exited non-zero recently. `docker logs <name>` shows why it stopped.

### container.restart-loop
**Fails** when a container is restarting right now, **warns** when it has
restarted more than `container_restart_warn` (5) times. Read its logs; it
usually crashes on start (bad config, missing secret, dependency down).

### container.oom
**Fails** when a container was killed for running out of memory.
**Warns** when the kernel killed processes inside it for memory while it
kept running, or it uses over 90% of its memory limit (needs the
collector or sudo). Raise the limit or fix the leak.

### container.health
**Fails** when a container is unhealthy, **warns** when its health check
has started failing.

### container.exposure
**Warns** when a container publishes a port on all addresses that is not
in `container_expose_allow`. Docker's own firewall rules bypass firewalld
and ufw, so such a port is open to the network whatever the host firewall
says. Publish on one address (`127.0.0.1:8080:80`) or list it as
expected.

### container.privileges
**Warns** on privileged containers, host networking, risky capabilities
(`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`,
`ALL`) and the runtime socket mounted into a container. Each of these
lets the container take over the host.

### container.image-age
**Warns** when a container runs an older image than the one its tag now
points to (pulled but not recreated: recreate it), and when an image was
built more than `container_image_max_age_days` (180) ago.

### container.image-cves
Reads Trivy or Grype reports you point it at (`container_cve_reports`).
**Fails** at `container_cve_fail` (critical), **warns** at
`container_cve_warn` (high), and warns about running images with no
report. Skips until you set reports up.

### container.limits
**Fails** when a memory limit is above the host's RAM. **Warns** when CPU
limits add up to more than `container_cpu_overcommit` (2.0) times the
host's CPUs, and on containers with no memory limit when
`container_require_memory_limit` is set.

### container.subnets
**Fails** when a container network overlaps a route the host uses: every
real host in that range becomes unreachable from the box. **Warns** when
container networks overlap each other. Move Docker's pools with
`default-address-pools` in `/etc/docker/daemon.json`.

### container.lan-overlap
**Warns** when devices elsewhere on the saved map have addresses inside
one of this host's container networks: containers cannot reach them.
Same fix as `container.subnets`.

### container.mtu
**Fails** when a container interface's MTU is above the host uplink's,
**warns** when a container network's MTU is. Common with VXLAN, WireGuard
or cloud uplinks at 1450 while Docker stays at 1500: large TLS handshakes
and downloads stall. Set `mtu` in `daemon.json` or on the network.
Reading container interfaces needs the collector.

### container.switch-mtu
The same comparison carried through the saved map to the switch port the
host plugs into.

### container.dns
**Fails** when a container has no nameserver, or uses a loopback address
inside the container where nothing listens (usually copied from the
host's `127.0.0.53` stub). Needs the collector. Give the runtime real DNS
servers (`dns` in `daemon.json`).

### container.forwarding
**Fails** when IPv4 forwarding is off on a host with bridge networks, or
the firewall's FORWARD chain drops traffic with Docker's rules missing
(often after a firewall reload wiped them). Set `net.ipv4.ip_forward = 1`
in `/etc/sysctl.d`, or restart Docker to put its rules back.

### container.disk
**Fails** or **warns** when the runtime's data directory passes
`fs_fail_pct` / `fs_warn_pct`, and warns when unused images hold a large
share of it. `docker system df` and `docker image prune` help.

### container.logs
**Warns** on containers logging to `json-file` without `max-size`, and on
log files over `container_log_max_mb` (1024). Set `log-opts` `max-size`
and `max-file` in `daemon.json`.

### container.collector-sandbox
Shown when the collector ran. **Warns** when it ran without Landlock
(not on the host, or an old collector that did not say) or without its
seccomp filter; **passes** otherwise, naming what was enforced and any
gap (TCP is restricted only from Linux 6.7). Set `collector_sandbox:
files` or `full` to make the collector refuse to run instead.

## NFS and SMB

See [NFS and SMB file shares](../guides/file-shares.md). nav never touches
a mount; these come from kernel counters, logs and config files.

### NFS client

#### nfs.mounts
Lists the NFS mounts. **Warns** when part of the data could not be read.

#### nfs.not-responding
**Fails** when the kernel logged `server not responding` without a later
`OK`, or a mount had major timeouts during the sample. **Warns** when a
server stopped responding and came back. Check the server, and the
network path to it. Skips instead of passing when the kernel log could
not be read (no journal access, or a `journalctl` without `-g`, as on
RHEL 7).

#### nfs.retrans
**Warns** when over `nfs_retrans_warn_pct` (1%) of calls were
retransmitted: packet loss, a congested link, or an overloaded server.

#### nfs.latency
**Warns** when average round trips for READ, WRITE, COMMIT, GETATTR,
LOOKUP or ACCESS are over `nfs_rtt_warn_ms` (20 ms). If requests wait to
be sent much longer than the round trip, the client is the bottleneck;
try `nconnect=`.

#### nfs.backlog
**Warns** when requests waited for a transport slot during the sample.

#### nfs.stale
**Warns** on `Stale file handle` errors: the export moved or the file
system changed under the clients. Remount. Skips when the kernel log
could not be read.

#### nfs.mount-options
**Fails** on `proto=udp` (silent data corruption on fast links) and NFSv2.
**Warns** on NFSv4.0 (4.1+ adds sessions), `soft` on read-write mounts
(I/O errors mid-write), `rsize`/`wsize` under 64 KiB, `noac` or
`actimeo=0`, and `lookupcache=none`.

#### nfs.fstab
**Warns** when an NFS mount is not in fstab (gone after a reboot), an
fstab entry is not mounted, or an fstab entry makes boot wait for the
server (add `nofail`, `_netdev` or `x-systemd.automount`).

#### nfs.locking
**Fails** when NFSv3 mounts use network locking but `rpc-statd` is not
running: locks fail or hang. Start `rpc-statd`, or mount with `nolock`
if nothing needs locks. Mounts found only inside containers count too.
**Skips** when nav could not read the systemd units.

#### nfs.idmap
**Warns** when NFSv4 with Kerberos is in use and the `Domain` in
`/etc/idmapd.conf` is unset, or differs from the DNS domain: users show
up as `nobody`.

#### nfs.kerberos
**Fails** when `sec=krb5` is used but `/etc/krb5.keytab` is missing or
`rpc-gssd`/`gssproxy` is not running. **Warns** when the clock is not
synchronized (Kerberos fails beyond 5 minutes of skew). The helpers are
not judged when nav could not read the systemd units.

#### nfs.server-reachable
**Fails** when a TCP connect to the server fails, or the server accepts
the connection but its NFS service does not answer.

### NFS server

#### nfs.server-running
**Fails** when `/etc/exports` exports paths but `nfs-server` is not
active. **Warns** when NFSv3 is served without `rpcbind`. Notes what nav
could not read, including an export path that did not answer within 10
seconds (a symlink into a hung network mount, say).

#### nfs.exports
**Fails** on `no_root_squash` to many clients, read-write to everyone,
and paths that do not exist. **Warns** on read-write or `no_root_squash`
to networks wider than `nfs_export_max_prefix` (/24), `insecure`,
`async` (acknowledged writes lost on a crash), exporting `/`, and
re-exported network file systems. Paths written with octal escapes
(`\040` for a space) in `/etc/exports` are decoded, as in etab. A path
that did not answer in time is not called missing.

#### nfs.exports-drift
**Warns** when `/etc/exports` and what the kernel serves differ. Run
`exportfs -ra`, or find who exported by hand.

#### nfs.threads
**Warns** when requests found no idle nfsd thread. Raise `threads` in
`/etc/nfs.conf` under `[nfsd]`.

#### nfs.versions
**Warns** when NFSv2 is enabled, when only NFSv4.0 is (4.1 and 4.2 are
better), or NFSv3 is on while every export needs Kerberos.

#### nfs.firewall
**Fails** when ufw or firewalld is active and NFS (2049) is not allowed.
**Warns** when a firewalld zone allows `nfs` but not `mountd` and
`rpc-bind`, which NFSv3 clients need.

#### nfs.export-space
**Fails** or **warns** when an exported file system passes `fs_fail_pct`
/ `fs_warn_pct`. Clients see "no space left" with no local cause.

#### nfs.selinux
**Warns** when SELinux is enforcing and an export's label cannot be
served (with the `nfs_export_all_*` booleans off). Relabel, or turn the
boolean on.

### SMB client

#### smb.mounts
Lists the SMB mounts.

#### smb.dialect
**Fails** on SMB1. **Warns** on SMB 2.x; 3.x adds encryption and secure
negotiation. Set `vers=3.1.1` (or `3.0`).

#### smb.security
**Fails** on weak `sec=` modes, a password in plain text in `/etc/fstab`,
and a credentials file other users can read (`chmod 600`). **Warns** when
the credentials file is not owned by root, when nav could not check a
credentials file at all (it stats `/root` files through sudo), and on
unencrypted mounts when `smb_require_seal` is set. `cred=` and `pass=`
count as `credentials=` and `password=`.

#### smb.reconnects
**Fails** when a connection, session or share needs reconnecting now.
**Warns** on reconnects since the cifs module loaded, or "has not
responded" messages.

#### smb.fstab
As `nfs.fstab`, for SMB mounts.

#### smb.server-reachable
**Fails** when a TCP connect to the server's port 445 fails.

### Samba server

#### samba.running
**Fails** when shares are configured but `smbd` is not running, or a
domain member's `winbind` is down. Notes what nav could not read,
including a share path that did not answer within 10 seconds.

#### samba.config
**Fails** on `testparm` errors and settings that allow SMB1. **Warns** on
`testparm` warnings and `ntlm auth` settings that allow NTLMv1.

#### samba.shares
**Fails** on a share path that does not exist, or a share guests can
write to. **Warns** on guest shares with `map to guest = bad user`,
`force user = root`, and share paths SELinux will not let smbd read
(`chcon -t samba_share_t` or `semanage fcontext`). Share settings made
in `[global]` (`read only = no`, `guest ok = yes`) count for every share
that does not set its own; `testparm -s` prints them only under
`[global]`.

#### samba.encryption
**Warns** when a share in `samba_require_encrypt_shares` is not
encrypted, or a client is connected over SMB1.

#### samba.domain
**Fails** when the trust with the domain controller (`wbinfo -t`) or
`net ads testjoin` fails. **Warns** when the clock is not synchronized,
or `net ads testjoin` did not answer within 30 seconds.

#### samba.firewall
**Fails** when firewalld or ufw is active and SMB (445) is not allowed.
For ufw, a rule allows it by port (`445`, `445/tcp`, `139,445/tcp`, a
range), by the `Samba` profile, or for any port from a source.

#### samba.share-space
As `nfs.export-space`, for share paths.

### Client and server together

These need both the client and the server in the inventory, checked in
the same run.

#### netfs.export-match
**Fails** when the server no longer exports the path, the export does not
list this client, or the mount's `sec=` is not allowed. **Warns** when a
read-write mount is exported read-only to it. When the mount has
`clientaddr=`, only that address is matched against the export's
clients. For NFSv4, paths are relative to an export with `fsid=0` (or
`fsid=root`) when there is one, and a mount of a directory above the
exports (`server:/`) is the server's pseudo file system: it passes when
an export under it lists this client.

#### netfs.share-match
**Fails** when the Samba server has no such share. **Warns** when a
read-write mount is a read-only share. A mount of a directory inside a
share (`//server/share/sub`) is matched on the share.

#### netfs.version-match
**Warns** when a mount uses an older NFS version than both ends support.

#### netfs.idmap-match
**Warns** when client and server use different NFSv4 ID-mapping domains.

#### netfs.clock
**Warns** or **fails** when client and server clocks differ; Kerberos
fails beyond 5 minutes.

#### netfs.path-mtu
**Warns** when a hop on the saved map between client and server has a
smaller MTU than the endpoints send. Large reads stall.

#### netfs.server-load
**Warns** on the server, not the network, when several clients are slow
to one server and that server is short of nfsd threads.

#### netfs.latency-trend
**Warns** when a mount's round trips rose past `nfs_rtt_trend_factor`
(2x) since the last saved check run, and by more than
`nfs_rtt_trend_floor_ms` (5 ms).

#### netfs.stat-probe, netfs.read-probe
Opt-in probes through the collector: a timed `statfs` on the mounts in
`netfs_probe_mounts`, and a direct read of the files in
`netfs_read_probe`. **Fail** when the probe does not finish in time (the
mount is hung) or `statfs` fails. **Warn** on a slow `statfs`, a failed
read (nav never creates the file; make one with `dd`), or a read slower
than `netfs_read_min_mibps`.

#### netfs.collector-sandbox
The same as `container.collector-sandbox`, for the collector runs the
NFS checks make.
