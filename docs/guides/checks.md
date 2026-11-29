# Running checks and collecting facts

Two commands do most of the work:

- `nav check` logs in, reads the device and grades what it finds:
  pass, warn, fail.
- `nav collect` logs in and reads the same things, but only reports them.
  Use it when you want the numbers behind a check, or an inventory of what
  is on a box.

Both are read-only. They run the same commands an engineer would type
(`ip addr`, `df`, `/interface print`, SNMP walks), never anything that
changes a device.

## Picking devices

With no options, every target in the inventory is checked. Narrow it with:

| Option | Picks |
|--------|-------|
| `-t web-1` | one target by name; repeat for more (`-t web-1 -t web-2`) |
| `-g core` | every target in a group |
| `-l role=leaf,site=dc1` | targets whose labels match all of these |
| `--kind switch` | `host`, `switch` or `cluster` |
| `-m linux` | only this module's checks (`linux`, `mikrotik`, `snmp`, `container`, `netfs`) |

The options combine: `nav check -g lab --kind switch` checks the switches
in the lab group. `nav modules list` shows the modules and what each one
reads.

## Reading the results

```
TARGET   MODULE     CHECK                   STATUS  MESSAGE
navdev   linux      linux.default-route     pass    default via 10.0.10.1 dev ens18
navdev   container  container.exposure      warn    docker/web publishes 8080/tcp on all addresses ...
switch1  mikrotik   mikrotik.ntp            fail    NTP client is turned off (...)
map:default topology topology.loop          pass    no device hears itself and the links form no loop
```

- **TARGET** is the device. Rows like `map:default` are about the network
  as a whole (from the saved map), and `ntp:...` rows compare clocks across
  devices.
- **CHECK** is the check's ID. Look it up in the
  [check reference](../reference/checks.md) for what it means and how to
  fix it.
- **STATUS**: `pass`, `warn` (a risk, worth a look), `fail` (broken, fix
  it), `skip` (nothing to judge, or nav could not read it; the message
  says which), `error` (the module could not run at all, usually a login
  problem).
- **MESSAGE** says what nav saw, in words. Many messages include the fix,
  such as the RouterOS command to run.

A `skip` is not a problem in itself. `linux.bgp: no BGP peers configured`
just means there is nothing to check. Read the skips once on a new site,
though: `container.dns: container resolv.conf not read (collector_push is
off)` tells you a deeper check is available if you turn it on.

## Output formats

```sh
nav check -o table      # the default, for people
nav check -o json       # every field, for scripts and tickets
nav check -o yaml
```

JSON and YAML include each check's `details`, the numbers it judged
(thresholds, counters, interface names). Paste them into a ticket.

## Checks that look across devices

Some problems only show when you compare devices. `nav check` adds these
on its own:

- **Topology checks** (`topology.*`) compare both ends of every link in the
  saved map: VLANs, MTU, speed, duplex, loops. They use the latest map that
  `nav discover` or `nav map --save` saved, so they contact nothing extra.
  Refresh the map when the network has changed. `--no-topology` leaves them
  out, and `--network <name>` picks another saved network.
- **Clock checks** (`ntp.*`) compare every device's clock with the others.
  `--no-ntp-fleet` leaves them out. See [Time sync](time-sync.md).
- **Container and file-share joins** (`container.switch-mtu`,
  `netfs.export-match` and friends) match a host with its switch port or
  its NFS server.

## Thresholds

Every threshold is a *var*. Set it for a whole device type in its access
profile, or for one device on the target:

```yaml
access:
  linux:
    match: {platform: linux}
    vars:
      fs_warn_pct: 80        # warn when a filesystem is 80% full (default 85)
      mem_warn_pct: 15       # warn under 15% free memory (default 10)

targets:
  - name: build-1
    kind: host
    platform: linux
    address: 10.0.10.40
    vars:
      fs_warn_pct: 92        # this box runs full on purpose
```

The [inventory reference](../reference/inventory.md#module-vars) lists
every var with its default.

## sudo

Some facts need root: firewall rules, which process owns a socket,
`lldpctl` for the map, rootful Podman. nav uses sudo when you allow it:

- `vars: {sudo: true}`: passwordless sudo (`sudo -n`).
- `become_credentials: password` (ask once per run), `keyring:<name>` (from
  the keyring) or `ssh` (reuse the login password).
- `-K` on the command line asks for the sudo password of every selected
  host for this run.

Without sudo those checks still run; they skip the parts that need root
and say so.

## Saving runs

```sh
nav check --save
nav collect --save
nav runs list
```

A saved run is what `nav diff latest` compares against, and some checks
use the last saved run to see a trend (NFS latency rising, a container
restarting more often). Saving costs nothing extra, so `--save` is a good
habit on a site you look after.

## In scripts and CI

The exit code tells you how it went:

| Code | Meaning |
|------|---------|
| `0` | everything passed (warnings and skips do not count against it) |
| `1` | nav itself failed: a bad inventory, a missing file |
| `2` | a check failed, or a device could not be read |

```sh
nav check -g core -o json > core-checks.json || echo "core has failures"
```

## Slow or large sites

- `--concurrency 8` (the default) is how many devices nav reads at once.
- `--timeout 30s` bounds the whole run on each device. Big switches with
  large route tables may want `timeout: 60s` in their access profile.
- `--ssh-connect-timeout 10s` is how long to wait for an SSH handshake.
