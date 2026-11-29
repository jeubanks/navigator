# NFS and SMB file shares

The `netfs` module checks NFS and SMB on Linux hosts, from both sides:

- **clients**: the mounts, how healthy the server looks from here, the
  mount options, fstab;
- **servers**: NFS exports and Samba shares, the services behind them,
  firewall, space, SELinux.

When the client and the server are both in your inventory, nav also
matches them up: does the export still exist, does it admit this client,
do versions and ID mapping agree.

```sh
nav check -m netfs
nav check -g storage -m netfs -o json
```

## The first rule: nav never touches a mount

A hung `hard` NFS mount blocks any process that looks at it, and that
process cannot be killed. So nav never runs `ls`, `df` or `stat` on a
network mount. Everything comes from the kernel's own bookkeeping:

- `/proc/self/mountstats`, read twice a few seconds apart
  (`netfs_sample_s`, 5), for retransmissions, round trips and queueing;
- the kernel log, for `server not responding` and `stale file handle`;
- `/proc/fs/cifs/DebugData` for SMB sessions;
- a plain TCP connect to each server, and for NFS a "do nothing" RPC call
  to see that the NFS service itself answers.

If you want an end-to-end probe of a mount you trust, you can opt in (see
[Active probes](#active-probes)).

## What a run looks like

```
navdev  netfs  nfs.mounts            pass  /mnt/nfs-navtest (127.0.0.1:/srv/nfs/navtest v4.2)
navdev  netfs  nfs.not-responding    warn  server 127.0.0.1 stopped responding 3 time(s) since boot and came back
navdev  netfs  nfs.fstab             warn  /mnt/nfs-navtest (127.0.0.1:/srv/nfs/navtest) is mounted but not in /etc/fstab, so it is gone after a reboot ...
navdev  netfs  nfs.server-reachable  pass  connected to 127.0.0.1:2049 in 13 ms (NFS answers RPC), 127.0.0.1:445 in 12 ms
navdev  netfs  nfs.firewall          warn  firewalld zone public allows nfs but not mountd and rpc-bind, which NFSv3 clients need
navdev  netfs  samba.config          pass  smb.conf has no errors and no weak protocol settings
navdev  netfs  netfs.export-match    pass  every NFS mount matches an export that allows this client
```

Every check is in the [check reference](../reference/checks.md#nfs-and-smb),
with what it means and the usual fix.

## Common stories

**"The share is slow."** Look at `nfs.retrans` (packet loss or a busy
server), `nfs.latency` (slow round trips; if the time waiting to be sent
is much bigger than the round trip, the client is the bottleneck and
`nconnect` may help), `nfs.backlog`, and on the server `nfs.threads`. With
several clients in the inventory, `netfs.server-load` says whether the
server is the common factor. `netfs.path-mtu` catches the classic jumbo
frame client behind a 1500 MTU hop, which shows up as stalls on large
reads rather than errors.

**"Files belong to nobody."** That is NFSv4 ID mapping: `nfs.idmap` and
`netfs.idmap-match` compare the `Domain` in `/etc/idmapd.conf` on both
ends.

**"It worked until the reboot."** `nfs.fstab` and `smb.fstab` find mounts
that are not in fstab (gone after a reboot) and fstab entries that make
boot wait for a server.

**"Mount gets permission denied."** `netfs.export-match` checks the
client's address against the export list, and `sec=` against the export.
On the server, `nfs.selinux` and `samba.shares` catch SELinux labels that
block the share.

## sudo

Most of this reads without root. Some server-side reads (firewall zones,
`exportfs -v`, `testparm`, the Kerberos keytab) want sudo; without it
those checks skip and say so.

## Active probes

These are off unless you name the mounts or files. They need the
[collector](containers.md#the-collector), because the collector can be
left behind safely if the mount hangs, where a shell command would hang
nav's SSH session.

```yaml
vars:
  collector_push: true
  netfs_probe_mounts: [/mnt/projects]        # time a statfs on these mounts
  netfs_read_probe: [/mnt/projects/big.iso]  # read existing files with O_DIRECT (never written)
  netfs_read_probe_mb: 64                    # how much of each to read, at most 1024
  netfs_read_probe_timeout_s: 30
  netfs_read_min_mibps: 0                    # warn below this throughput; 0 only reports it
```

Saved check runs (`nav check --save`) let `netfs.latency-trend` warn when
round trips grow compared with last time.

## Settings

Set these on the `linux` access profile or on one target. Defaults shown.

```yaml
vars:
  netfs_sample_s: 5                  # seconds between two mountstats readings; 0 off
  nfs_retrans_warn_pct: 1
  nfs_rtt_warn_ms: 20
  netfs_probe_reachability: true     # TCP connect to each server
  nfs_probe_timeout_s: 2
  netfs_ignore_mounts: ["/mnt/scratch*"]   # also inside containers and services
  nfs_rtt_trend_factor: 2            # latency-trend: warn when round trips double...
  nfs_rtt_trend_floor_ms: 5          # ...and grow by more than this
  nfs_export_max_prefix: 24          # rw or no_root_squash exports wider than /24 warn or fail
  smb_require_seal: false            # warn on SMB mounts without encryption
  samba_require_encrypt_shares: []   # Samba shares that must have smb encrypt = required
```

The design notes are in [network-storage.md](../network-storage.md).
