# Time synchronization checks

`nav ntp` runs the time checks on the selected targets and prints one row
per target; `nav check` runs the same checks among the others. Everything
is read-only: query tools and print commands, never a change to the
client.

## What each module reads

| Target | Client | Read with |
|---|---|---|
| Linux | chrony | `chronyc -c -n tracking`, `chronyc -c -n sources`, `server`/`pool`/`peer` lines of the chrony configuration |
| Linux | systemd-timesyncd | `timedatectl timesync-status`, `timedatectl show-timesync` |
| Linux | ntpd, ntpsec | `ntpq -c rv`, `ntpq -pn`, the `ntp.conf` server lines |
| RouterOS | built-in client | `/system ntp client` (v7 `status`, `synced-server`, `synced-stratum`, `system-offset`; v6 `last-update-from`, `last-update-before`, `poll-interval`), `/system ntp client servers`, `/system clock` |
| SNMP | any | NTPv4-MIB (RFC 5907) `ntpEntStatus` scalars, HOST-RESOURCES-MIB `hrSystemDate` |

None of these need root. On Linux `systemctl is-active` says which daemon
runs; without systemd nav asks chronyc and ntpq directly. When chrony or
ntpd runs, it is the one in charge (timesyncd steps aside for them); two
or more running at once is a warning.

All clients report the same way: the offset is the local clock minus the
reference (positive means the target is ahead), and the stratum is the
target's own (its reference's plus one). ntpq and `timedatectl
timesync-status` print the RFC 5905 offset (server minus local) and
timesyncd prints the server's stratum, so nav negates the one and adds one
to the other. Peer names too wide for ntpq's column (IPv6 addresses) are
joined with the data on the following line.

RouterOS v6's SNTP client keeps `last-update-from` after its server stops
answering, so nav counts it synchronized only while `last-update-before`
(the age of the last update) is within four `poll-interval`s, or within an
hour when no poll interval is shown; an older update reports the server as
unreachable. v6's `last-adjustment` is the step the last update applied,
not the current offset, so v6 reports no offset.

Most switches implement neither standard NTP MIB (RouterOS does not), so
over SNMP the NTP checks usually skip, and `hrSystemDate` still feeds the
skew check below.

## Checks on one target

Each module prefixes its own name: `linux.ntp`, `mikrotik.ntp`, `snmp.ntp`.

- `<module>.ntp`: fails when no client runs, the client is off, or it is
  not synchronized (leap "not synchronised", stratum 16, chrony following
  its own `local` clock); warns or fails on the offset the client reports
  (`ntp_offset_warn_ms` 100, `ntp_offset_fail_ms` 1000), on a stratum above
  `ntp_max_stratum` (off by default), and when two daemons run.
- `<module>.ntp-sources`: fails when no source is reachable or none is
  configured, warns when some are unreachable, when a source is a
  falseticker, or with fewer reachable than `ntp_min_sources` (1). RouterOS
  reports only the server it synced to, and SNMP only the active reference.
- `<module>.ntp-servers`: with `ntp_servers` set, fails when the target uses
  none of them and warns when one is missing or another is configured.
  Names match the configuration or the resolved source address, so
  `ntp_servers: [10.0.10.1]` matches chrony's `server _gateway`.

`ntp_check: false` turns all three into skips. The vars work in access
profiles, so one profile matching `{kind: [host, switch], labels: {site:
dc1}}` sets the policy for a site.

## Checks across targets

These carry module `ntp`. `nav check --no-ntp-fleet` leaves them out.

- `ntp.skew`, per target: nav reads each clock (`date -u +%s.%N`,
  `/system clock`, `hrSystemDate`) between two readings of its own, so the
  skew against nav's clock is known to within half the round trip, plus
  half a second for clocks that print whole seconds. Targets are compared
  with the targets whose client is synchronized (their median), else with
  the median of three or more clocks, else with nav's clock. One device
  read two ways (the same address over SSH and SNMP) counts once. It warns
  or fails when the difference, less the measurement uncertainty, is over
  `ntp_skew_warn_ms` (500) or `ntp_skew_fail_ms` (2000).
- `ntp.controller-clock`: warns when nav's own clock is off from that
  reference, which is why skew is not measured against nav's clock alone.
- `ntp.source-mismatch`: warns when targets follow different sets of time
  sources. A source that is itself a target is followed to that target's
  sources, so hosts syncing from the core switch agree with the switch,
  also when they reach the same upstream through two switches.
  Host-relative names (`_gateway`) are replaced by the address they
  resolved to.
- `ntp.source-reachability`: warns when a server answers none of the
  targets that use it (down, or blocked near it), or answers some targets
  but not others (routing or firewalls from those).

## Limits

- The RouterOS v7 fields for a synchronized client follow the RouterOS
  documentation; switch1, the lab switch, has its client off, so only that
  state is recorded from a device.
- The NTPv4-MIB is read from its RFC; no lab device implements it.
- Skew is only as good as the round trip: over a slow SSH link the
  uncertainty grows, and the check subtracts it before grading.
