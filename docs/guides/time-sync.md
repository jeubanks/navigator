# Time sync

Clocks that drift apart break things in ways that do not look like clock
problems: Kerberos logins fail, TLS certificates are "not yet valid", logs
from two devices cannot be lined up, file times on shares look wrong.

`nav ntp` checks every target's NTP client and compares the clocks with
each other:

```sh
nav ntp
nav ntp -g lab
nav ntp -t navdev -o json
```

```
TARGET   MODULE    CLIENT    SYNCED  STRATUM  REFERENCE  OFFSET  SKEW    STATUS  FINDING
navdev   linux     chrony    yes     3        10.0.10.1  +3µs    0ms     pass    chrony synchronized to 10.0.10.1, stratum 3, offset +3µs
switch1  mikrotik  routeros  off     -        -          -       -60.3s  fail    mikrotik.ntp: NTP client is turned off (...); ntp.skew: clock 60.3s behind navdev (NTP-synchronized), ±566ms
```

`nav check` runs the same checks along with everything else.

## What nav reads

- **Linux**: chrony (`chronyc`), systemd-timesyncd (`timedatectl`) or ntpd
  (`ntpq`), whichever runs.
- **MikroTik**: `/system ntp client` and `/system clock`.
- **SNMP**: the NTPv4-MIB where the device has it, and the device clock
  (`hrSystemDate`) for skew. Many switches, RouterOS among them, lack the
  NTPv4-MIB, so only skew is checked there.

## The columns

- **SYNCED**: whether the client says it is synchronized.
- **OFFSET**: how far the client thinks it is from its time source;
  positive means the device is ahead, for every client.
- **SKEW**: how far the device's clock is from the others, as nav measured
  it. nav reads each clock between two readings of its own, so it knows
  the skew to within half the round trip (the `±` figure), plus half a
  second for clocks that only print whole seconds.

Skew is measured against the targets that are NTP-synchronized, not
against your laptop. If your laptop's own clock is the odd one out,
`ntp.controller-clock` says so.

## Telling nav which servers to use

Set the site's NTP servers once, and nav checks every device uses them:

```yaml
access:
  time-dc1:
    match: {kind: [host, switch], labels: {site: dc1}}
    vars:
      ntp_servers: [10.0.0.1, 10.0.0.2]
      ntp_max_stratum: 4
```

Profile vars add to other profiles, so this sits alongside your `linux`
and `routeros` profiles. Names match either the configuration or the
address they resolved to, so `ntp_servers: [10.0.10.1]` matches chrony's
`server _gateway`.

## The checks

On each device (the prefix is the module: `linux.`, `mikrotik.`, `snmp.`):

- `.ntp`: is a client running and synchronized, and is its offset small.
- `.ntp-sources`: can it reach its time sources.
- `.ntp-servers`: does it use the servers in `ntp_servers`.

Across devices:

- `ntp.skew`: this clock is apart from the others.
- `ntp.controller-clock`: your laptop's clock is off.
- `ntp.source-mismatch`: devices follow different time sources.
- `ntp.source-reachability`: a time server answers some devices but not
  others, or none at all.

Details and fixes: [check reference](../reference/checks.md#time-sync).
`nav check --no-ntp-fleet` leaves the cross-device checks out.

## Settings

Defaults shown. They work on Linux, RouterOS and SNMP targets alike.

```yaml
vars:
  ntp_check: true              # false skips the per-device NTP checks
  ntp_offset_warn_ms: 100
  ntp_offset_fail_ms: 1000
  ntp_max_stratum: 0           # warn above this stratum; 0 off
  ntp_min_sources: 1           # warn with fewer reachable sources
  ntp_servers: []              # the servers it must use; unset: not checked
  ntp_skew_warn_ms: 500
  ntp_skew_fail_ms: 2000
```
