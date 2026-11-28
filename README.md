# Navigator

Navigator (`nav`) is a single Go binary for diagnosing and configuring Linux hosts,
network switches and clusters, with a full CLI and a TUI over the same
core library.

First targets: **Linux**, **MikroTik RouterOS** switches and **Kubernetes**
clusters. See [docs/design.md](docs/design.md) for the architecture and
roadmap.

## Status

Early scaffold. Working today: inventory with groups, labels and selectors;
the module registry and engine; local exec; SSH with agent, key file or
password auth (prompted, or from the OS keyring), known_hosts verification
and connection reuse; the Linux module over local or SSH, collecting OS,
CPU, packages, services, block devices, filesystems, users and network
configuration (interfaces, bonds, VLANs, bridges, routes, DNS, firewall,
listening ports) and checking load, memory, filesystems and failed services;
table, JSON and YAML output. The MikroTik module reads RouterOS read-only over
the v7 REST API or SSH (v6 and v7): identity, resources, interfaces, bridges
and VLANs, addresses, routes, MNDP/LLDP/CDP neighbours, the bridge host table
and ARP, with health checks and map links labelled by confidence. The SNMP
module reads any vendor's switch or router over SNMP v1, v2c or v3 (GET and
WALK only) through standard MIBs (IF-MIB, BRIDGE and Q-BRIDGE, LLDP, CDP,
IP-MIB, IP-FORWARD, BGP4, OSPF, IEEE 802.3ad LAG, ENTITY and HOST-RESOURCES)
and fills the same map and routing model, so checks and links work the same.
`nav map` reads all of them (LLDP/CDP/MNDP neighbours, bridge FDB tables,
ARP, interfaces and bonds, plus `lldpctl`, `ip neigh` and `bridge fdb` on
Linux, where lldpd is optional) and stitches one topology: switch-to-switch links, LAGs, where hosts
plug in and what sits behind neighbours nav cannot read, each link labelled
confirmed, reported, inferred or assumed. It draws a text tree, a links
table, JSON/YAML, Graphviz DOT, Mermaid or CSV, and can save snapshots.
`nav map check` (and `nav check`, from the latest snapshot) looks across
links for loops spanning tree does not block, native VLAN, tagged VLAN,
speed, duplex and MTU mismatches, one-sided neighbours and incomplete LAGs.
`nav discover` maps the inventory, follows neighbours within a scope, saves
the map and proposes new RouterOS, Linux and SNMP targets (`--write` adds
them). With `--range` (or no inventory at all) it first sweeps address
ranges without credentials, as `nav scan` does: TCP connects, the ARP
table, SSH/HTTP/TLS greetings, MikroTik MNDP and, with a configured
community, SNMP sysDescr. With no `navigator.yaml`, `nav discover --write`
starts one.
`nav tui` browses the inventory, collects facts and runs checks on one target
or the whole list, and draws the latest saved map with its topology checks;
it only reads, and its bottom line shows the matching `nav` command.
Kubernetes is a registered stub. Apply, drift and reports come later.

## Quick start

```sh
make build
./bin/nav modules list
./bin/nav check                       # no inventory: checks localhost
./bin/nav collect -o json
./bin/nav inventory list -i examples/inventory.yaml -l site=dc1 --kind switch
./bin/nav map                         # topology tree of every target
./bin/nav map -o dot | dot -Tsvg > map.svg
./bin/nav map -o mermaid --hosts      # paste into Markdown; --hosts lists end hosts
./bin/nav map links -o csv            # one row per link
./bin/nav map --save                  # keep a snapshot; later: nav map --from latest
./bin/nav discover                    # map, follow neighbours, save, propose targets
./bin/nav discover --write            # ...and add the proposals to navigator.yaml
./bin/nav scan auto                   # sweep this machine's subnets, no credentials
./bin/nav discover --range auto --write   # no inventory yet: sweep, then start navigator.yaml
./bin/nav map check                   # loops, VLAN/MTU/speed/duplex mismatches
./bin/nav tui                         # terminal UI: inventory, facts, checks, map
```

Global flags: `-i/--inventory` (or `NAVIGATOR_INVENTORY`, default
`./navigator.yaml`), `-o/--output table|json|yaml` (`nav map` also takes
`text`, `dot`, `mermaid` and `csv`), `--concurrency`,
`--timeout`, `-v`.

Targeting: `-t/--target`, `-g/--group`, `-l/--selector key=value,...`,
`--kind`, and `-m/--module` for `collect`, `check` and `map`. `nav map` adds
`--root <device>`, `--hosts`, `--ascii`, `--network <name>`, `--save`,
`--rescan` and `--from <file|latest>`; once a network has a saved snapshot,
`nav map` with no targets named draws it without contacting anything.
`nav discover` adds `--scope <cidr>`, `--depth N`, `--write`, `--yes` and
the sweep flags `--range <cidr|a-b|auto>`, `--timing cautious|balanced|aggressive`,
`--ports`, `--icmp`, `--snmp <ref>`, `--no-mndp` and `--no-identify`, which
`nav scan <range|auto>...` takes too;
`nav check` adds `--network` and `--no-topology`; `nav tui` takes the
selection flags, `-m`, `-k`, `-K`, `--network` and `--ascii`. Snapshots live in `$XDG_STATE_HOME/navigator` or
`~/.local/state/navigator` (`%LocalAppData%\navigator` on Windows;
`NAVIGATOR_STATE_DIR` overrides).

Exit codes: `0` ok, `1` error, `2` a check failed or a target errored.

SSH logins use keys by default. For hosts without a key, set
`credentials: password` to be prompted once per user and host, or store the
password in the OS keyring and use `credentials: keyring:<name>`:

```sh
./bin/nav keyring set navdev          # prompts, saves to Keychain / Secret Service / Credential Manager
./bin/nav collect -t web-1 --ask-pass # or prompt for every selected SSH target
```

SNMP targets use `transport: snmp` (implied by `platform: snmp`). The v2c
community, or the SNMPv3 auth and privacy passwords, are credential
references too (`keyring:<name>`, `env:<VAR>` or `password`), and SNMP
targets never inherit credentials from `defaults`:

```yaml
- name: sw-access-1
  kind: switch
  platform: snmp
  address: 10.0.0.21
  credentials: keyring:sw-snmp          # nav keyring set sw-snmp
  vars:
    snmp_version: 2c                    # or 3, with snmp_user, snmp_auth_protocol,
                                        # snmp_priv_protocol, snmp_priv_credentials
```

Logins shared by a device type go in access profiles once, not on every
target. A target's own fields win, then profiles it names in `access:`,
then profiles matched by group or label, by platform, by kind, and last
`defaults`; `nav inventory show <target>` prints where each value came
from, and `nav inventory access` lists the profiles:

```yaml
access:
  linux:   {match: {platform: linux}, user: ops, become_credentials: keyring:ops-sudo}
  routeros: {match: {platform: routeros}, transport: ssh, user: nav-ro, credentials: "file:~/.ssh/nav", discover: true}
  snmp-ro: {match: {platform: snmp}, transport: snmp, credentials: keyring:snmp-ro}
```

`discover: true` lets `nav discover` log in to new devices with that
profile, and `--write` then adds them without repeating it. SNMP targets
only take logins from profiles with `transport: snmp`.

Root-only facts (firewall rules, socket owners, and `lldpctl` for `nav map`) use sudo when a target sets
`vars.sudo: true` (passwordless sudo) or `become_credentials`: `password`,
`keyring:<name>`, or `ssh` to reuse the login password. `-K/--ask-become-pass`
prompts for the sudo password of every selected SSH target.

## Development

```sh
make test     # unit tests
make race     # with the race detector
make lint     # golangci-lint v2
make help     # all targets
```

Work happens on `develop`; pull requests target `develop`.

### Adding a module

1. Create `modules/<name>/` with a type implementing `module.Module` plus any
   of `Collector`, `Checker`, `Discoverer`, `Applier`.
2. Call `module.Register(New())` in `init()`.
3. Blank-import it in `modules/all/all.go`.
4. Test it with `pkg/transport/fixture` and recorded output in `testdata/`.
