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
listening ports) and checking load, memory, filesystems and failed services,
plus network misconfiguration: default route and gateway reachability,
duplicate and overlapping addresses, link state, speed and duplex, MTU
across VLANs, bonds and bridges, error counters (sampled twice to see
whether they rise), DNS resolvers and search domains, the FQDN resolving to
the host, strict rp_filter on multi-homed hosts, unexpected IP forwarding
and interfaces configured outside NetworkManager;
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
speed, duplex and MTU mismatches, one-sided neighbours and incomplete LAGs,
and joins each Linux server with its switch port (VLANs the server tags
but the port does not carry, MTU above the port's) and every ARP table
(one address answering from two MACs).
`nav ntp` (and `nav check`) grades time synchronization: on Linux
(chrony, systemd-timesyncd or ntpd), RouterOS and SNMP agents with the
NTPv4-MIB, whether a client runs and is synchronized, its offset, stratum
and reachable sources, and the servers it must use (`vars.ntp_servers`);
across targets, clocks that sit apart from the NTP-synchronized ones (nav
reads every clock and knows the reading to within half the round trip),
nav's own clock when it is the odd one out, targets that follow different
time sources and servers some targets cannot reach (docs/time-sync.md).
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
Projects keep customers apart: each project has sites, and each site its
own inventory, saved maps, saved runs and baselines (`nav project`,
`nav site`, `--project`/`--site`). `nav baseline save` records the targets'
config, facts, check results and maps, and `nav diff` shows what drifted
since, against the targets now, the latest saved runs or another baseline,
with exit code 2 on drift for CI; the TUI's Drift view does the same.
The container module reads Docker and Podman (rootful and rootless) on
Linux hosts without installing anything: the engine API over the SSH
connection's unix-socket forwarding (GET requests to a fixed list of
paths only), or the runtime's CLI, through sudo when allowed. It collects
containers, networks and images (env var values redacted) and checks
runtimes that are installed but down, crashed or restart-looping
containers, OOM kills, health checks, ports published on all addresses
(and where Docker's rules let them past firewalld or ufw), privileged
containers and socket mounts, stale or old images, limits, container
subnets that overlap the host's routes (and, through the saved map,
other devices' addresses), IPv4 forwarding and Docker's firewall rules,
storage and unbounded logs. Containers appear in `nav map` behind their
host's veth or bridge, and their MTU is checked against the switch port
the host plugs into. containerd and CRI-O are read through crictl, and
`nav container images` lists running images by digest for a scanner whose
reports `container.image-cves` then reads. The pushed collector runs under
Landlock, so the kernel forbids it any file write or TCP connection. With `collector_push: true`
nav also copies a 1.2 MB Linux helper (`nav-collector`) to the host, runs
it once (as root through sudo when allowed) and it deletes itself; it reads
each container's interfaces, MTU, routes and DNS from inside its network
namespace and its cgroup memory and OOM-kill counts, for `container.mtu`,
`container.dns` and `container.oom`. See
[docs/remote-collector.md](docs/remote-collector.md).
The netfs module checks NFS client mounts without ever touching them (a
hung hard mount would block any tool that does): servers not responding
from the kernel log, retransmissions, latency and transport backlog from
two readings of `/proc/self/mountstats`, stale file handles, risky mount
options, mounts missing from or left out of fstab, NFSv3 locking helpers,
and a TCP connect to each server; on NFS servers, exports open too
widely, exports that drifted from `/etc/exports`, nfsd thread starvation,
enabled versions, firewalld and ufw rules, export space, SELinux, and the
Kerberos and ID-mapping setup; for SMB mounts, the dialect, NTLM and
plaintext or world-readable credentials, broken or reconnecting sessions;
and on Samba servers, testparm errors, SMB1 or NTLMv1 allowed, guest
access, missing or mislabelled share paths, AD trust, firewall and space.
Across targets it matches each mount with its server: the export or share
still exists and admits the client, versions, ID-mapping domains, clocks,
the MTU along the path in the saved map, and servers several clients are
slow to. With the collector it also finds network mounts inside
containers and other mount namespaces, names the containers using each
host mount and volume, and (opt-in) times a statfs on named mounts and a
read-only O_DIRECT read of named files; saved check runs give latency
trends.
See
[docs/network-storage.md](docs/network-storage.md).
Kubernetes is a registered stub. Apply and reports come later.

## Quick start

```sh
make build
./bin/nav init                        # guided setup: project, site, ranges, logins, sweep, day0 baseline
./bin/nav init --edit                 # change the current site the same way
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
./bin/nav tui                         # terminal UI: inventory, facts, checks, map, drift
./bin/nav baseline save golden        # record config, facts, checks and maps
./bin/nav diff golden                 # what changed since; exit 2 on drift
```

### Guided setup: nav init

`nav init` sets up a site step by step instead of many single commands:

1. the project (customer) and site, and where nav keeps their data;
2. the networks to sweep: this machine's subnets to tick (none is ticked
   when it is on several networks) or ranges to type;
3. the kinds of devices there, one per module that offers it (Linux,
   MikroTik RouterOS, switches over SNMP). Each asks once how nav logs in
   to all devices of that kind and becomes an access profile. Secrets are
   written only as references; a keyring password can be stored right away
   in the project's own keyring service;
4. a cautious sweep (no logins), a table of what it found to keep or drop,
   and the SSH host keys to trust in the site's own known_hosts;
5. the site's `navigator.yaml` with every option listed (unused ones
   commented out), then a first read-only collect and check saved as the
   baseline `day0`.

`nav init --edit` (also `nav project edit`, `nav site edit`, or `w` in the
TUI) changes an existing site: add, change or remove device types and
their logins, change the ranges, sweep again and review what is new or
gone, add or remove targets, trust host keys, add or remove sites. Only the
lines that change are rewritten, so comments and hand edits stay, and the
diff is shown before anything is saved.

`--save-answers file.yaml` records the choices (references only) and
`--answers file.yaml` replays them without a terminal; with `--edit` an
answers file applies just what it sets. See
[examples/init-answers.yaml](examples/init-answers.yaml). `--accessible`
asks line by line for screen readers and simple terminals.

### Projects, sites and baselines

Consultants and teams that look after several customers keep each one in
a project, with a site per location or network. A site has its own
inventory, maps, runs, baselines and SSH `known_hosts`, and a project reads
`keyring:<name>` passwords from its own keyring service
(`navigator/<project>`), so nothing crosses between customers, even when
they use the same private addresses:

```sh
./bin/nav project add acme --description "ACME Corp" --import ./navigator.yaml --site hq --use
./bin/nav site add branch-2 --inventory ~/clients/acme/branch2.yaml   # use a file in place
./bin/nav project list                 # * marks the current project
./bin/nav project show                 # project, site, inventory, data dir, keyring service
./bin/nav --project globex --site dc1 check     # one command elsewhere
./bin/nav keyring set switch-admin     # stored for the current project only
./bin/nav known-hosts import           # copy keys ~/.ssh/known_hosts already trusts for this site
./bin/nav known-hosts add -g switches  # or fetch, show the fingerprint, and ask
./bin/nav known-hosts list
./bin/nav project use --none           # back to ./navigator.yaml (the default project)
```

The project and site come from `--project`/`--site`, then
`NAVIGATOR_PROJECT`/`NAVIGATOR_SITE`, then `nav project use`. With none,
nav works exactly as before: `./navigator.yaml` or `-i`, with data straight
under the state directory. `nav project add --dir <path>` keeps a project's
data elsewhere (an encrypted volume, say), and `--state-dir` or
`NAVIGATOR_STATE_DIR` moves the whole state directory.

Baselines and drift, per site:

```sh
./bin/nav baseline save before-upgrade --note "pre RouterOS 7.16"
./bin/nav baseline list
./bin/nav diff before-upgrade                    # against the targets now (read-only)
./bin/nav collect --save && ./bin/nav check --save
./bin/nav diff before-upgrade latest             # against the latest saved runs and maps
./bin/nav diff before-upgrade after-upgrade --only checks,map -o json
./bin/nav map diff                               # latest map against the one before
```

`nav diff` reports config (inventory), facts, check status and map
(devices and links) changes. Uptime, counters and usage are left out
unless `--all`; `--ignore` and `drift.ignore` in the inventory leave out
more. Exit code `2` when anything changed.

Global flags: `-i/--inventory` (or `NAVIGATOR_INVENTORY`, default
`./navigator.yaml`), `-o/--output table|json|yaml` (`nav map` also takes
`text`, `dot`, `mermaid` and `csv`), `--concurrency`,
`--timeout`, `-v`, `--project`, `--site` and `--state-dir`.

Targeting: `-t/--target`, `-g/--group`, `-l/--selector key=value,...`,
`--kind`, and `-m/--module` for `collect`, `check` and `map`. `nav map` adds
`--root <device>`, `--hosts`, `--ascii`, `--network <name>`, `--save`,
`--rescan` and `--from <file|latest>`; once a network has a saved snapshot,
`nav map` with no targets named draws it without contacting anything.
`nav discover` adds `--scope <cidr>`, `--depth N`, `--write`, `--yes` and
the sweep flags `--range <cidr|a-b|auto>`, `--timing cautious|balanced|aggressive`,
`--ports`, `--icmp`, `--snmp <ref>`, `--no-mndp` and `--no-identify`, which
`nav scan <range|auto>...` takes too;
`nav check` adds `--network`, `--no-topology`, `--no-ntp-fleet` and `--save` (`nav collect`
takes `--save` too); `nav tui` takes the
selection flags, `-m`, `-k`, `-K`, `--network` and `--ascii`. Snapshots,
projects, runs and baselines live in `$XDG_STATE_HOME/navigator` or
`~/.local/state/navigator` (`%LocalAppData%\navigator` on Windows;
`--state-dir` or `NAVIGATOR_STATE_DIR` overrides).

Exit codes: `0` ok, `1` error, `2` a check failed, a target errored, or
`nav diff` found drift.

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

`make build` builds the collector for linux amd64 and arm64 first and
embeds it; a plain `go build ./cmd/nav` has no collector (set
`NAV_COLLECTOR_DIR` to a directory of `nav-collector-linux-<arch>` builds).
`make ci` is the gate before anything lands on `develop`: the tests with the race detector, a Windows build of the tests, then
golangci-lint as Linux, macOS and Windows. `nav collector list` and `nav collector
verify` show and check the embedded collector builds.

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
5. To appear in `nav init`, implement `module.SetupProvider`: a
   `SetupSpec` with the device type, the platforms it claims from a sweep,
   its access profile match and the questions that fill the profile. The
   wizard asks them; nothing in it names a module.
