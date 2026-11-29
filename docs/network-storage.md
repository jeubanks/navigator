# NFS and SMB diagnostics

Status: phases S1 (safe NFS client), S2 (NFS server), S3 (SMB and
Samba), S4 (across targets), S5 (collector tasks) and S6 (opt-in
performance probes) are built; see [What S1 built](#what-s1-built),
[What S2 built](#what-s2-built), [What S3 built](#what-s3-built),
[What S4 built](#what-s4-built), [What S5 built](#what-s5-built) and
[What S6 built](#what-s6-built).

Network file systems fail in ways that look like something else: an
application hangs, a backup is slow, files show up owned by `nobody`, a
host takes ten minutes to boot. nav already reads the hosts on both ends
and the switches between them, so it can do what an engineer does by hand:
read the client's mounts and the kernel's per-mount statistics, read the
server's exports or shares, and join them across targets and through the
saved network map.

This covers, on Linux:

- **NFS clients**: v3, v4.0, v4.1 and v4.2 mounts (`nfs`, `nfs4`).
- **NFS servers**: the kernel server (`nfsd`) and its exports.
- **SMB clients**: kernel CIFS/SMB3 mounts (`cifs`, `smb3`).
- **Samba servers**: file shares, and Samba as an AD domain member
  (winbind). Samba as an AD domain controller is out of scope at first.

Windows file servers and NAS appliances are not targets (nav has no WinRM
or vendor API for them), but every client-side check works against them,
and SNMP already reads many NAS boxes for interfaces and disks.

It follows the same rules as the rest of nav: read-only, agentless by
default over SSH, sudo only when the inventory allows it, and the
collector ([remote-collector.md](remote-collector.md)) only where a
project allows it and only for what plain SSH cannot do well.

## Contents

- [The first rule: never touch a hung mount](#the-first-rule-never-touch-a-hung-mount)
- [Data sources](#data-sources)
- [Data model](#data-model)
- [Checks](#checks)
- [Cross-target checks](#cross-target-checks)
- [Active probes](#active-probes)
- [Where the collector helps](#where-the-collector-helps)
- [Containers and Kubernetes](#containers-and-kubernetes)
- [Module and configuration](#module-and-configuration)
- [Testing and lab](#testing-and-lab)
- [Phased plan](#phased-plan)
- [Open questions](#open-questions)

## The first rule: never touch a hung mount

A `hard` NFS mount whose server is gone makes every process that touches
it wait in uninterruptible sleep (`D` state) until the server returns.
Such a process cannot be killed, not even with `SIGKILL`, and `timeout`
does not help. A diagnostic tool that runs `df`, `stat`, `ls` or `find` on
such a mount does not just fail: it leaves a stuck process on a production
host and can pile up more on every run.

So nav never calls `statfs`, `stat` or anything that opens a path on an
NFS or SMB mount unless the user asks for it per mount. Everything about a
mount's health comes from places that do not block:

- `/proc/self/mountinfo` (what is mounted, with which options),
- `/proc/self/mountstats` (per-mount NFS counters, read from kernel memory),
- `/proc/fs/cifs/DebugData` and `/proc/fs/cifs/Stats`,
- the kernel log (`journalctl -k` or `dmesg`),
- TCP connects and RPC pings to the server from the client.

**This applies to code nav already has.** The Linux module runs `df -PT
-B1` and `df -Pi`, which `statfs` every mounted file system, network ones
included. On a host with a dead hard mount that blocks until nav's
timeout and leaves `df` stuck in `D` state. Phase S1 fixes this first:
`df` gets `-x nfs -x nfs4 -x cifs -x smb3 -x fuse.sshfs -x 9p -x ceph -x
glusterfs`, and space on network file systems is reported only from the
server side, or by an explicit per-mount probe.

**Paths nav picks by name.** Export and share paths and SMB credentials
files are skipped when their text lies under a network mount point, but
a symlink into a mount passes that test. So the commands that resolve
them (`test -d`, `ls -Zd`, `df -l`, `stat`), and `net ads testjoin`, run
under `timeout -k 2` when the host has coreutils `timeout`: 10 seconds
for a path, 30 for the join test. A path that does not answer is
reported as not read instead of missing. This bounds the wait whenever
the kernel lets the stuck process be killed (NFS RPC waits can be,
since Linux 2.6.25); when it cannot, the target timeout still ends
nav's side.

## Data sources

All of these are read with plain SSH. "root" marks what needs sudo.

### NFS client

| Source | What it gives |
|--------|---------------|
| `/proc/self/mountinfo` | mounts: source `server:/export`, mount point, fs type, every option the kernel actually uses (`vers`, `proto`, `hard`/`soft`, `timeo`, `retrans`, `rsize`, `wsize`, `sec`, `nconnect`, `actimeo`, `lookupcache`, `local_lock`, `clientaddr`) |
| `/proc/self/mountstats` | per mount: age, server address and port, transport counters (connects, idle time, sends, receives, bad XIDs, request backlog), and per-operation counts, retransmissions, major timeouts, bytes, queue time, RTT and total execution time |
| `/etc/fstab`, systemd mount and automount units | what should be mounted, with `_netdev`, `nofail`, `x-systemd.automount`, `x-systemd.mount-timeout` |
| `/etc/nfs.conf`, `/etc/nfsmount.conf`, `/etc/idmapd.conf` | defaults, NFSv4 ID-mapping domain |
| `systemctl show` for `rpcbind`, `rpc-statd`, `nfs-idmapd`, `rpc-gssd`, `gssproxy`, `nfs-client.target` | lock and Kerberos helpers that must run |
| `/proc/net/rpc/nfs`, `nfsstat -c` | client-wide RPC calls, retransmissions, auth refreshes |
| kernel log since boot or the last run | `server X not responding, still trying`, `server X OK`, `Stale file handle`, `NFS: state manager`, lease expiry, `RPC: AUTH_GSS upcall failed` |
| `klist -k` (root), `/etc/krb5.conf`, time sync facts | Kerberos for `sec=krb5`, `krb5i`, `krb5p` |

### NFS server

| Source | What it gives |
|--------|---------------|
| `exportfs -v` (root), `/var/lib/nfs/etab` | the exports the kernel serves now, with resolved options |
| `/etc/exports`, `/etc/exports.d/*.exports` | what is configured, to compare with the above |
| `/proc/fs/nfsd/versions`, `/proc/fs/nfsd/threads`, `/proc/fs/nfsd/pool_stats` | enabled versions, thread count, requests that waited for a thread |
| `/proc/net/rpc/nfsd`, `nfsstat -s` | server calls per operation, bad calls, reply cache hits, read-ahead and thread use where the kernel still reports them |
| `rpcinfo -p localhost` | registered RPC programs (mountd, nlockmgr, statd ports) |
| `systemctl show` for `nfs-server`, `nfs-mountd`, `rpcbind`, `rpc-statd`, `nfsdcld` | service state |
| `ss -H -tulnp` (already collected), firewall facts (already collected) | 2049, 111 and mountd ports listening and allowed |
| Linux filesystem facts | space and inodes of exported file systems (local on the server, so `df` is safe there) |
| `ls -Zd <export>` with SELinux enforcing | context on exported paths |

### SMB client

| Source | What it gives |
|--------|---------------|
| `/proc/self/mountinfo` | `cifs`/`smb3` mounts: `//server/share`, `vers`, `sec`, `seal`, `cache`, `actimeo`, `uid`, `forceuid`, `credentials=` path, `multichannel`, `nosharesock` |
| `/proc/fs/cifs/DebugData` (root on most kernels) | per session: dialect, server, status (good, need reconnect), channels, signing and encryption, share status |
| `/proc/fs/cifs/Stats` | reconnects, open files, SMB requests, failures |
| kernel log | `CIFS: VFS: \\server has not responded in N seconds. Reconnecting`, `cifs_mount failed`, `Send error`, `STATUS_LOGON_FAILURE` |
| `/etc/fstab` and the `credentials=` file's mode (a `stat` of the local file, which is safe) | plaintext `password=` in fstab, world-readable credential files |
| `cifs.upcall`, `request-key.conf`, `klist` | Kerberos mounts |

### Samba server

| Source | What it gives |
|--------|---------------|
| `testparm -s --suppress-prompt` | the effective `smb.conf`, plus its warnings and errors |
| `smbstatus -j` (root, Samba 4.16+), else `smbstatus -b -S -L` | sessions with dialect, encryption and signing; open files; locks |
| `systemctl show` for `smb`/`smbd`, `nmb`/`nmbd`, `winbind` | service state |
| `wbinfo -t`, `wbinfo -P`, `net ads testjoin` (root), `net ads info` | AD membership, trust, DC in use, clock offset |
| `ls -Zd <share path>` | SELinux context (`samba_share_t`) when enforcing |
| `ss`, firewall facts | 445 (and 139) listening and allowed |

## Data model

A vendor-neutral `pkg/netfs` model, filled by the client and server
readers and saved in facts like everything else:

```go
type Mount struct {
    Type       string // nfs, nfs4, cifs, smb3
    Server     string // as written: name or address
    ServerAddr string // the address the kernel uses (mountstats, DebugData)
    Remote     string // /export/path or share name
    MountPoint string
    Version    string // 3, 4.2, 3.1.1
    Proto      string // tcp, rdma, udp
    Hard       bool
    Sec        string // sys, krb5, krb5i, krb5p, ntlmssp
    Options    map[string]string
    InFstab    bool
    Automount  bool
    Stats      *MountStats // NFS: from mountstats; SMB: from DebugData/Stats
}

type MountStats struct {
    AgeSeconds   int64
    Connects     int64
    Backlog      int64              // requests waiting for a transport slot
    Ops          map[string]OpStats // READ, WRITE, GETATTR, LOOKUP, ACCESS, COMMIT...
    Reconnects   int64              // SMB
    SessionState string             // SMB: Good, NeedReconnect...
    Encrypted    *bool              // SMB
    Signed       *bool              // SMB
}

type OpStats struct {
    Ops, Transmissions, MajorTimeouts int64
    BytesSent, BytesRecv              int64
    QueueMS, RTTMS, ExecuteMS         float64 // averages per op
    Errors                            int64   // kernels that report it
}

type Export struct {
    Path    string
    Clients []ExportClient // host, netgroup, CIDR or *, with options
    FSID    string
}

type Share struct {
    Name, Path        string
    ReadOnly, Guest   bool
    ValidUsers        []string
    Encrypt, Browseable string
}
```

Counters are cumulative since mount, so rates need two readings. nav takes
both in one run where it matters (`netfs_sample_s`, default 5 seconds,
like `net_counter_sample_s`), and also compares with the last saved run.

## Checks

Every threshold is a var, so an access profile can set it for a class of
hosts. Status words follow the rest of nav: fail is broken now, warn is a
risk or a degradation.

### NFS client

| Check | Fails / warns when |
|-------|--------------------|
| `nfs.not-responding` | fail: the kernel logged `not responding` for a server without a later `OK`, or a mount's major timeouts rose during the sample. warn: such messages since the last run, or since boot when there is no run |
| `nfs.retrans` | warn: retransmissions above `nfs_retrans_warn_pct` (1%) of operations on a mount, overall or during the sample (packet loss, a congested link, or an overloaded server) |
| `nfs.latency` | warn: average RTT or execution time for READ, WRITE, GETATTR or COMMIT above `nfs_rtt_warn_ms` (20 ms on a LAN) during the sample; queue time well above RTT means the client is the bottleneck (too few slots, `nconnect`) |
| `nfs.backlog` | warn: requests waiting for a transport slot during the sample |
| `nfs.stale` | warn: `Stale file handle` errors logged (export moved or file system changed under the clients) |
| `nfs.mount-options` | fail: `proto=udp` (NFSv3 over UDP on fast links corrupts data silently when IP fragment IDs wrap). warn: `soft` on a read-write mount (a timeout returns an I/O error mid-write, and applications rarely recover cleanly); NFSv3 or v4.0 where the server offers 4.1+, `rsize`/`wsize` below 64 KiB, `noac` or `actimeo=0` (heavy GETATTR load), `lookupcache=none`, `sync` with no stated reason, `timeo`/`retrans` far from defaults |
| `nfs.fstab` | fail: a network mount in fstab without `_netdev` or a `nofail`/automount, on a host whose boot waits for it. warn: an fstab NFS entry not mounted now; a mounted NFS file system not in fstab or a unit (lost on reboot) |
| `nfs.locking` | fail: NFSv3 mounts without `nolock`/`local_lock` while `rpc-statd` is not running (locks fail or hang) |
| `nfs.idmap` | warn: NFSv4 mounts and an `idmapd.conf` `Domain` that differs from the host's DNS domain or (when the server is a target) the server's domain: files appear owned by `nobody` |
| `nfs.kerberos` | fail: `sec=krb5*` mounts while `rpc-gssd`/`gssproxy` is down, no host keytab entry for `nfs/` or `host/`, or the clock offset from time facts exceeds 5 minutes. warn: keytab key versions older than the KDC's (when readable) |
| `nfs.server-reachable` | fail: TCP connect to the server's 2049 (or the mount's port) fails or the NFS NULL RPC gets no answer within `nfs_probe_timeout` (2s). warn: connect slower than `nfs_rtt_warn_ms` |

### NFS server

| Check | Fails / warns when |
|-------|--------------------|
| `nfs.server-running` | fail: exports configured but `nfs-server` not active, or `rpcbind`/`mountd` missing for v3 clients |
| `nfs.exports` | fail: `no_root_squash` or `rw` exported to `*` or a network wider than `nfs_export_max_prefix` (/24); an export path that does not exist or is not a mount point the admin meant (exporting the root fs by accident). warn: `insecure`, `no_subtree_check` absent on a non-root export of a shared fs (older kernels), `async` (acknowledged writes lost on server crash), duplicate or overlapping exports with different options, `fsid` missing on file systems without a UUID |
| `nfs.exports-drift` | warn: `/etc/exports` differs from what the kernel serves (`exportfs -ra` not run, or someone exported by hand) |
| `nfs.threads` | warn: requests waited for an nfsd thread during the sample (`pool_stats` deferred or thread-woken counters rising faster than packets), or the thread count is the distro default (8) on a server with many clients |
| `nfs.versions` | warn: NFSv2 enabled; NFSv3 enabled with Kerberos-only exports; v4.0 only |
| `nfs.firewall` | fail: firewalld or ufw active and 2049 (plus 111 and mountd for v3) not allowed for the exported networks |
| `nfs.export-space` | fail/warn: an exported file system over `fs_fail_pct`/`fs_warn_pct`, which clients see as `ENOSPC` with no local cause |
| `nfs.selinux` | warn: SELinux enforcing and an export whose context NFS cannot serve (`nfs_export_all_rw`/`ro` booleans off and no `public_content_t`/`nfs_t`) |

### SMB client

| Check | Fails / warns when |
|-------|--------------------|
| `smb.dialect` | fail: `vers=1.0` (SMB1). warn: `vers=2.0`/`2.1`, or no `vers=` where the kernel default is older than the server offers |
| `smb.security` | fail: `sec=ntlm` or `ntlmv2` without signing; `password=` in fstab; a `credentials=` file readable by other users. warn: no `seal` on a share crossing an untrusted network (`smb_require_seal`), signing off |
| `smb.reconnects` | fail: a session in `NeedReconnect` now. warn: reconnects rose since the last run or during the sample; `has not responded` logged |
| `smb.fstab` | as `nfs.fstab` |
| `smb.kerberos` | as `nfs.kerberos` for `sec=krb5` mounts: `cifs.upcall` configured, keytab or credential cache, clock offset |
| `smb.server-reachable` | fail: TCP 445 connect fails within `smb_probe_timeout` |

### Samba server

| Check | Fails / warns when |
|-------|--------------------|
| `samba.running` | fail: shares configured and `smbd` not active; `winbind` down on a domain member |
| `samba.config` | fail: `testparm` errors. warn: its warnings; `server min protocol` below SMB2_02; `ntlm auth = yes`; `map to guest = bad user` with writable guest shares |
| `samba.shares` | fail: a share path that does not exist; a writable `guest ok` share. warn: SELinux enforcing and a share path without `samba_share_t` (or the `samba_export_all_*` boolean), `force user = root` |
| `samba.encryption` | warn: `smb encrypt` off for shares marked sensitive by `samba_require_encrypt_shares`; sessions (from smbstatus) without signing or encryption where required |
| `samba.domain` | fail: `wbinfo -t` trust check fails, or `net ads testjoin` fails. warn: clock offset from the DC over 2 minutes (Kerberos fails at 5), DC SRV records (`_ldap._tcp.dc._msdcs.<realm>`) not resolving |
| `samba.firewall` | fail: 445 not allowed while firewalld or ufw is active |
| `samba.share-space` | as `nfs.export-space` for share paths |

## Cross-target checks

When both ends are in the inventory, nav joins them, as it joins servers
with switch ports today. These run on the saved results of a run (`nav
check` over the selection), so they need no extra connections:

| Check | What it compares |
|-------|------------------|
| `netfs.export-match` | each client mount's `server:/path` against the server's exports: the export exists, the client's address is in its client list, and `ro`/`rw` and `sec` agree with the mount |
| `netfs.share-match` | each SMB mount against the Samba server's shares and its `server min protocol` and encryption settings |
| `netfs.version-match` | the mount's version is the best both sides support |
| `netfs.idmap-match` | NFSv4 ID-mapping domains on client and server |
| `netfs.clock` | client and server clocks within Kerberos skew |
| `netfs.path-mtu` | through the saved map: the client's port, the server's port and the links between, using the existing MTU joins (`topology.host-mtu-mismatch`). A jumbo-frame client behind a 1500 MTU hop to its NFS server shows up as hangs on large reads, not errors |
| `netfs.server-load` | many clients reporting high RTT to one server while that server's nfsd threads are saturated points at the server, not the network |

The map already knows which switch ports carry each host, so a report can
say "the 4 clients slow to nas-1 all cross sw-core-1 port 12, which has
CRC errors" by combining these with the switch checks.

## Active probes

Read-only, bounded, and only from the client side unless stated:

- **TCP connect** to 2049 or 445 with a 2-second timeout, using bash's
  `/dev/tcp` as the DNS probe already does (no `nc` needed).
- **NFS NULL RPC** (procedure 0, which does nothing on the server) to
  check the RPC layer answers, sent by the collector or by `rpcinfo -T tcp
  <server> nfs` when present.
- **Path MTU** to the server with `ping -M do -s <mtu-28>` (2 packets),
  when the client's interface MTU is above 1500.
- **Per-mount stat probe**: off by default. `netfs_probe_mounts:
  [/mnt/data]` names mounts nav may `stat` to measure a GETATTR round trip;
  nav runs it only after the non-blocking checks show the mount responding,
  through the collector (a thread that may be abandoned, see below), with a
  2-second limit.
- **Read probe**: off by default and never automatic. `netfs_read_probe:
  {path: /mnt/data/.nav-probe, mb: 64}` reads an existing file with
  `O_DIRECT` to measure throughput. nav never writes, never creates the
  file, and refuses paths outside a configured mount.

No probe mounts anything, writes anything, or authenticates to a share.

## Where the collector helps

Plain SSH covers phase S1 to S4. The collector adds:

- **Mount namespaces.** Containers and systemd services with private
  mounts see mounts the host's `/proc/self/mountinfo` does not show.
  `/proc/<pid>/mountinfo` and `/proc/<pid>/mountstats` are readable as
  root without entering anything, so the collector reads them for every
  container PID it already has from the container module, in one round
  trip (a `mountstats` task kind).
- **Two samples in one call.** Reading `mountstats` twice with a few
  seconds between and returning the differences, instead of two SSH round
  trips and two full copies of a large file (it can be megabytes on a host
  with hundreds of mounts).
- **Safe stat probes.** A `stat` on a mount that turns out to be hung
  blocks only the thread doing it. The collector runs each probe on its
  own thread, gives up after the limit, reports `hung`, and exits. Its
  process then lingers in `D` state until the server returns, which is the
  one exception to "nothing left behind", so it is opt-in per mount and
  documented as such.
- **NULL RPC without rpcinfo.** A few dozen lines of ONC RPC over TCP,
  standard library only.

## Containers and Kubernetes

- Docker and Podman volumes with the `local` driver and `type=nfs` or
  `type=cifs` options are network mounts the host mounts when the
  container starts. The container module already reads volume options; the
  netfs checks then cover them like any other mount, and `container.*`
  messages name the containers that depend on a failing mount.
- In Kubernetes, NFS and SMB persistent volumes (in-tree, `nfs.csi.k8s.io`,
  `smb.csi.k8s.io`) are mounted by the kubelet on nodes. When the
  Kubernetes phase starts, nav maps PV and PVC to the node mount under
  `/var/lib/kubelet/pods/.../volumes/`, so a pod stuck in
  `ContainerCreating` with a mount error, or a pod slow on its volume, leads
  to the same node-side checks.

## Module and configuration

A new module, `netfs` (kind `host`, platform `linux`), with `Collect`
and `Check`, reading through the same SSH runner as the Linux module. The
cross-target checks run in the engine's post-run step that already joins
results for the topology checks. Vars, all optional:

```yaml
vars:
  # netfs_sample_s: 5            # seconds between two mountstats readings; 0 off
  # nfs_retrans_warn_pct: 1
  # nfs_rtt_warn_ms: 20
  # nfs_probe_timeout: 2s
  # nfs_export_max_prefix: 24    # rw/no_root_squash wider than this fails
  # smb_require_seal: false
  # smb_probe_timeout: 2s
  # samba_require_encrypt_shares: []
  # netfs_probe_reachability: true   # TCP connect and NULL RPC to each server
  # netfs_probe_mounts: []       # mounts nav may stat (opt-in; see the hung-mount rule)
  # netfs_read_probe: {}         # {path: ..., mb: 64}: read-only throughput test
  # netfs_ignore_mounts: []      # mount point patterns to leave out, in containers too
```

Root is needed for `exportfs -v`, `/proc/fs/cifs/DebugData` on newer
kernels, `smbstatus`, `net ads testjoin` and `klist -k`. Those sections run
through sudo with `vars.sudo` or `become_credentials`, and report
`needs root` otherwise, as the Linux module does.

## Testing and lab

- Parsers are tested against recorded `mountstats`, `mountinfo`,
  `DebugData`, `exportfs -v`, `testparm -s` and `smbstatus -j` output,
  including kernels from RHEL 8 to current and a mountstats sample from a
  hung mount (major timeouts rising, backlog non-zero).
- Lab: navdev can be NFS server and client at once (export a directory,
  mount it over the loopback and over its LAN address), and run Samba with
  one share mounted back with `cifs`. Breaking things on purpose (stopping
  `nfs-server` under a `hard` mount, `vers=1.0`, a `no_root_squash` export
  to `*`) gives recorded fixtures for each failing check. It needs
  `nfs-utils`, `samba` and `cifs-utils` installed, which needs John's sudo.
- The hung-mount rule gets a test: the module's command list for a host
  with NFS mounts must contain nothing that opens a path on them.

## What S1 built

`pkg/netfs` (model and parsers for mountinfo, mountstats with two-sample
differences, fstab and kernel log events) and `modules/netfs` (module
`netfs`, kind `host`, platform `linux`). The Linux module's `df` became
`df -l` first (on `develop`).

- **Reads, none of which touch a mount:** `/proc/self/mountinfo`,
  `/proc/self/mountstats` (once for `nav collect`; twice,
  `netfs_sample_s` apart, for `nav check`), `/etc/fstab`, `systemctl show`
  for rpcbind, rpc-statd, nfs-idmapd, rpc-gssd and gssproxy, and
  `journalctl -k -b -g` for NFS, lockd, RPC and CIFS messages (through
  sudo when the user cannot read the journal and sudo is allowed). The
  reachability probe is a bash `/dev/tcp` connect to each server's port
  under `timeout`, with its time in milliseconds.
- **Checks:** `nfs.mounts` (what is mounted, and anything not read),
  `nfs.not-responding`, `nfs.retrans`, `nfs.latency` (from the sample when
  there was traffic, else since-mount averages over 100 calls, with a note
  when queue time exceeds round trip), `nfs.backlog`, `nfs.stale`,
  `nfs.mount-options`, `nfs.fstab`, `nfs.locking` and
  `nfs.server-reachable`. A host with no NFS mounts or fstab entries gets
  one `nfs.mounts` skip.
- **The hung-mount rule is a test:** every command the module runs
  against three recordings is checked not to name a network mount point
  and not to use a path-opening tool (`df`, `du`, `stat`, `ls`, `find`,
  `test`, `mountpoint`, `findmnt` and others).
- **Recorded on navdev** (NFSv4.2 export mounted back over loopback,
  `hard`): healthy after 64 MiB of traffic; with `nfs-server` stopped and a
  reader stuck in `D` state (`nfs.not-responding` and
  `nfs.server-reachable` fail, and `nav check` still finished in 6 s and
  the Linux module in 4 s, where the old `df` would have hung); and
  recovered (`nfs.not-responding` warns that the server stopped once and
  came back).

Left for later phases: `nfs.idmap` and `nfs.kerberos` (S2, with the
server side), SMB (S3), NULL RPC and `rpcinfo` probes, the path MTU probe,
and comparing counters with the last saved run.

## What S2 built

The server side joined the same `netfs` module, read alongside the client
side (the nfsd thread pool is sampled while mountstats is).

- **Reads:** `/etc/exports` and `/etc/exports.d/*.exports` (with quoted
  paths, `-defaults` and continuation lines), `/var/lib/nfs/etab` (what
  the kernel serves, with every option resolved, readable without root,
  so `exportfs -v` is not needed), `/proc/net/rpc/nfsd` (thread count),
  `/proc/fs/nfsd/pool_stats` twice, `systemctl show` for nfs-server,
  nfs-mountd, rpcbind, gssproxy, firewalld and ufw, `getenforce` and the
  `nfs_export_all_*` booleans, the idmapd Domain, the DNS domain, NTP sync
  and whether `/etc/krb5.keytab` exists. With sudo: `/proc/fs/nfsd/versions`
  and `firewall-cmd --list-all-zones` (or `ufw status`). Export paths are
  looked at (exists, SELinux label, `df -l`) only when they are local:
  a path under a network mount (a re-export) is never touched.
- **Checks:** `nfs.server-running`, `nfs.exports` (no_root_squash or rw
  to everyone or wider than `nfs_export_max_prefix`, insecure, async,
  exporting `/`, paths that do not exist, re-exports), `nfs.exports-drift`,
  `nfs.threads` (requests that found no idle thread: sockets enqueued
  minus threads woken, over 10%), `nfs.versions`, `nfs.firewall`
  (firewalld zones carrying clients that do not allow nfs, and NFSv3
  without mountd and rpc-bind; container and VM bridge zones are left
  out), `nfs.export-space`, `nfs.selinux`, and for client and server
  `nfs.idmap` and `nfs.kerberos` (they apply only to `sec=krb5*`, because
  with `sec=sys` the kernel sends numeric IDs).
- **Found on navdev:** `nfs.firewall` warns that the public zone allows
  `nfs` but not `mountd` and `rpc-bind`, so NFSv3 clients on the LAN could
  not mount it, which is true of the setup as made. A second recording
  with a deliberately bad export file (rw and no_root_squash to a /15,
  insecure, async, a path removed after exporting, a path that never
  existed, and an entry added without `exportfs -ra`) gives every
  `nfs.exports` and `nfs.exports-drift` finding. etab keeps listing an
  export whose path `exportfs` could not stat, which `nfs.exports`
  reports as a missing path.

## What S3 built

SMB joined the same `netfs` module.

- **Client reads:** `cifs` and `smb3` mounts from mountinfo and fstab,
  `/proc/fs/cifs/DebugData` (through sudo: without root current kernels
  show only its header) for each connection's dialect, TCP, session and
  share state and security type, `/proc/fs/cifs/Stats` for reconnects and
  failed operations, the kernel log's `has not responded` messages, and
  `stat` of fstab `credentials=` files (local files only). Port 445 joins
  the reachability probe.
- **Client checks:** `smb.mounts`, `smb.dialect` (SMB1 fails, 2.x warns),
  `smb.security` (`sec=ntlm`, plaintext `password=` in fstab, credentials
  files readable by others or not owned by root, and no `seal` when
  `smb_require_seal`), `smb.reconnects`, `smb.fstab` and
  `smb.server-reachable`.
- **Samba reads:** smb/smbd, nmb/nmbd and winbind units, `testparm -s`
  (only non-default settings, so Samba's defaults are assumed: read only,
  SMB2 minimum), its warnings and errors, `smbstatus -j` sessions (sudo),
  `wbinfo -t` and `net ads testjoin` on AD members, SELinux mode and the
  `samba_export_all_*` booleans, and share paths (local only) for
  existence, label and space. The firewall is read once for NFS and Samba.
- **Samba checks:** `samba.running`, `samba.config` (testparm errors and
  warnings, SMB1 allowed, NTLMv1), `samba.shares` (guest-writable shares,
  guest access with `map to guest = bad user`, `force user = root`, missing
  paths, SELinux labels smbd cannot read), `samba.encryption` (shares
  listed in `samba_require_encrypt_shares`, SMB1 sessions),
  `samba.domain`, `samba.firewall` and `samba.share-space`.
- **Recorded on navdev** with the `navtest` share mounted back as SMB
  3.1.1: everything passes but `smb.fstab` (the mount is not in fstab).
  The failing cases (SMB1, NTLM, plaintext passwords, reconnecting
  sessions, guest-writable shares, an AD trust failure) are unit tests on
  built inputs rather than a weakened live server.
- **Outages, not messages:** the kernel repeats `not responding` every
  minute or so during one outage, so `nfs.not-responding` now counts
  outages (runs up to the next OK).

Left for later: SMB Kerberos mounts (`cifs.upcall`, keytabs), SMB
multichannel and the server interfaces it advertises (navdev's Samba
advertises its `docker0` address to clients), and Samba as an AD domain
controller.

## What S4 built

- **A run-level hook.** `module.Joiner` lets a module look across every
  target's results after a `nav check` run (and `nav baseline save`), with
  the network's latest saved map. The CLI runs each joiner over its own
  module's results and adds what it returns, each finding on the target it
  is about. It runs with `-m` too.
- **What netfs hands the joiner.** Each target's first netfs result
  carries, under `details.netfs`, the host's addresses (`hostname -I`),
  FQDN and clock, its NFS and SMB mounts (with `clientaddr`, and whether
  `nfs.latency` flagged them), the exports it serves and its NFS versions,
  its Samba shares and minimum protocol, its ID-mapping domain, and
  whether its nfsd threads are starved.
- **Matching.** A mount belongs to the target that owns its `addr=` or
  server name (inventory name or address, FQDN, any of its addresses);
  a loopback mount belongs to its own host.
- **Checks**, on the client: `netfs.export-match` (the server still
  exports the path or one above it, NFSv4 paths taken relative to an
  `fsid=0` export and a mount above the exports read as the pseudo file
  system, its client list admits this client by `clientaddr` (only that
  address when the mount has one), else address, network, name or
  wildcard, a read-only export is not mounted read-write, and the mount's
  `sec` is allowed; netgroups are not judged), `netfs.share-match` (the
  share, the first part of the mount's path, exists and is not read only
  under a read-write mount, with `[global]` settings inherited), `netfs.version-match` (the mount uses the
  newest NFS version the server offers), `netfs.idmap-match` (Kerberos
  mounts only), `netfs.clock` (over 60 s warns, over 300 s fails), and,
  with a saved map, `netfs.path-mtu` (the shortest path of links between
  the two devices, any hop below what an endpoint sends). On the server:
  `netfs.server-load` when two or more clients are slow to it, saying so
  when its nfsd threads are also starved.
- **Verified** live on navdev, which mounts its own export and share over
  loopback (all four applicable joins pass), and with a three-host unit
  test (a client outside the export's network, a read-only export mounted
  read-write, a removed export, NFS 4.0 against a 4.2 server, mismatched
  ID-mapping domains, a missing share, 400 s of clock skew, a 1500 hop
  between two 9000 hosts, and two slow clients on a starved server).

## What S5 built

- **Shared collector settings.** `collector.PlanFor` reads
  `collector_push` and the other `collector_*` vars (and the project's
  deny policy) for any module; the container and netfs modules both use
  it.
- **`mounts` collector task.** It groups every process by its mount
  namespace (`/proc/<pid>/ns/mnt`), and for each namespace other than its
  own returns the network mount lines of `mountinfo`, the matching
  `mountstats` blocks read twice `netfs_sample_s` apart inside the
  collector (one round trip), the first process's name and its cgroup. It
  reads `/proc` only. nav then uses the superblock's `major:minor` to tell
  a mount another namespace shares with the host (a container's bind or
  volume: noted as `also seen by container <id> at /data`, containers only,
  because services with private mounts copy the whole host tree) from a
  mount only that namespace has, which joins the NFS or SMB checks under
  its own label, `/mnt/x (in container <id>)` or `(in pid N (comm))`,
  with its own counters.
- **Volumes.** A mount whose mount point is a Docker or Podman volume
  directory is labelled `(volume <name>)`, and `nfs.fstab` no longer asks
  for it (or for any namespace mount) in fstab.
- **NULL RPC without the collector.** After a TCP connect succeeds,
  `nfs.server-reachable` sends an ONC RPC NULL call (program 100003, the
  mount's NFS major version, procedure 0) with bash's `printf` over
  `/dev/tcp` and reads the 28-byte reply with `od`. A port that accepts
  connections but does not answer as NFS, or answers that the version is
  not served, fails. The collector keeps its rule of opening no network
  sockets.
- **Opt-in stat probe.** `netfs_probe_mounts` names mounts the collector
  may `statfs`, each on its own goroutine with `nfs_probe_timeout_s`;
  mounts whose server the kernel log shows as not responding are never
  probed. `netfs.stat-probe` fails a probe that does not return, and says
  that the collector process then stays in uninterruptible sleep until the
  server answers: the one exception to leaving nothing behind, which is
  why it is opt-in.
- **Verified on navdev** with an NFS-backed Docker volume used by a
  container and an NFS mount made inside a private mount namespace
  (`unshare -m`) that the host cannot see: nav found the volume, named the
  container that mounts it at `/data`, found the hidden mount (and warned
  that it is `soft` and on NFS 4.1 where the server offers 4.2), and got
  an RPC answer from the server. Both test setups are removed.

## What S6 built

- **Read probe.** `netfs_read_probe` lists existing files on the host's
  NFS or SMB mounts. The collector (`readprobe` task) reads up to
  `netfs_read_probe_mb` (64, at most 1024) MiB of each with `O_DIRECT`, so
  the page cache does not answer, in 1 MiB aligned reads, each file on its
  own goroutine bounded by `netfs_read_probe_timeout_s`. It opens files
  read-only and never creates, writes or truncates anything; a missing
  file is reported with a hint to create one. nav refuses paths that are
  not clean and absolute, not on a host network mount, or on a mount whose
  server the kernel log shows as not responding. `netfs.read-probe`
  reports MiB/s, warns below `netfs_read_min_mibps`, says when the file
  system refused `O_DIRECT`, and fails a read that does not finish (the
  collector then stays behind until the server answers, as with the stat
  probe). Without the collector the check is skipped with the reason.
- **Latency history.** The joiner hook now also gets the module's
  results from the latest saved check run (`nav check --save`), and each
  mount's join data carries its per-operation average round trip (from
  the sample when it had traffic, else since the mount).
  `netfs.latency-trend` warns when READ, WRITE, COMMIT, GETATTR, LOOKUP or
  ACCESS round trips grew more than `nfs_rtt_trend_factor` (2) times and
  by more than `nfs_rtt_trend_floor_ms` (5) since that run, so a fast
  mount's noise stays quiet.
- **Verified on navdev:** a 128 MiB probe file on the NFS export read at
  706 MiB/s over loopback with `O_DIRECT`; `/etc/passwd` and a missing
  file were refused and reported; two saved check runs in a row gave
  `netfs.latency-trend` a pass; no collector process was left behind.

## Phased plan

| Phase | Scope |
|-------|-------|
| **S1. Safe NFS client** (built) | fix the Linux module's `df` to skip network file systems; `pkg/netfs` model; mountinfo, mountstats (two samples), fstab and systemd units, kernel log, client services; `nfs.not-responding`, `nfs.retrans`, `nfs.latency`, `nfs.backlog`, `nfs.stale`, `nfs.mount-options`, `nfs.fstab`, `nfs.locking`, `nfs.server-reachable` (TCP) |
| **S2. NFS server** (built) | exports, etab, nfsd versions, threads and pool stats, services, firewall and SELinux; `nfs.server-running`, `nfs.exports`, `nfs.exports-drift`, `nfs.threads`, `nfs.versions`, `nfs.firewall`, `nfs.export-space`, `nfs.selinux`; `nfs.idmap`, `nfs.kerberos` |
| **S3. SMB** (built) | CIFS client mounts, DebugData and Stats, credentials files; Samba testparm, smbstatus, winbind and ADS; the `smb.*` and `samba.*` checks |
| **S4. Across targets** (built) | `netfs.export-match`, `share-match`, `version-match`, `idmap-match`, `clock`, `path-mtu` through the map, `server-load`; report wording that names the switch ports in the path |
| **S5. Collector tasks** (built) | `mountstats` per container and service mount namespace, in-process sampling, NULL RPC, opt-in stat probes on their own threads; container volumes and (with the Kubernetes phase) PVs |
| **S6. Opt-in performance probes** (built) | read-only throughput test on a named existing file; latency history across saved runs |

S1 should go before more container work, because the `df` fix removes a
real way for nav to hang a production host today.

## Open questions

1. Should the `df` fix in the Linux module land on `develop` right away,
   ahead of the rest? It changes what `linux.filesystems` reports (network
   file systems drop out of it). I recommend yes.
2. May I install `nfs-utils`, `samba` and `cifs-utils` on navdev and set up
   an export and a share for fixtures? I recommend yes; it needs your sudo.
3. Windows file servers and NAS appliances as targets (WinRM, vendor
   APIs) are left out. I recommend keeping it that way until a site needs
   it; client-side checks already cover them.
