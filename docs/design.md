# Navigator design

Navigator is a single Go binary, `nav`, for diagnosing and configuring Linux hosts,
network switches and clusters. It has a full CLI for scripting and CI, and a
TUI for interactive browsing of systems, configurations and reports. Both are
thin layers over one core library, so anything the TUI can do is also
scriptable from the CLI.

First targets:

- **Switches:** MikroTik RouterOS (v7 REST API, with SSH as fallback).
- **Clusters:** Kubernetes (client-go with kubeconfig contexts).
- **Hosts:** Linux, as the base diagnostic module that everything else builds on.

## Goals and non-goals

Goals:

- One static binary that can be dropped onto a jump host or node.
- Runs as a controller on engineers' macOS and Windows laptops as well as
  Linux servers (amd64 and arm64). Core code has no OS-specific behaviour
  outside small `_unix.go` / `_windows.go` files.
- Adding a new vendor, platform, check or config type means adding one package
  under `modules/` and one import line. No change to the core.
- Every command supports `table`, `json` and `yaml` output.
- Config changes are safe by default: plan and diff first, back up, apply,
  verify, and roll back on failure. Every apply is audited.

Non-goals (for now):

- Runtime-loaded plugins (Go's `plugin` package or external exec plugins).
- A long-running server or agent. Navigator runs, reports and exits.
- Replacing full config management (Ansible, Terraform). Navigator focuses on
  inspection, drift and targeted, reviewed changes.

## Repository layout

```
cmd/nav/              main package (binary `nav`); wires modules and runs the CLI
internal/cli/         Cobra commands (thin: parse flags, call engine, render)
internal/tui/         Bubble Tea TUI
internal/version/     build metadata set via -ldflags
pkg/inventory/        targets, groups, labels, selectors, inventory file loader
pkg/module/           module interfaces, result types, registry
pkg/engine/           concurrent fan-out of modules across targets
pkg/transport/        exec transports (local, SSH) and the Transport interface
pkg/transport/fixture recorded-output transport for tests
pkg/transport/snmp    read-only SNMP client (GET and WALK) over gosnmp
pkg/output/           table / JSON / YAML renderers
pkg/topology/         vendor-neutral map and routing model (observations, links, BGP, OSPF, LAGs)
pkg/netcheck/         BGP, OSPF and bond checks over that model, shared by modules
modules/linux/        Linux host diagnostics
modules/mikrotik/     MikroTik RouterOS switches
modules/snmp/         any switch or router over SNMP v1/v2c/v3 (standard MIBs)
modules/container/    Docker and Podman containers on Linux hosts
pkg/container/        vendor-neutral container model, GET-only engine API client, CLI readers
pkg/collector/        push-and-run of nav-collector over SSH; protocol/, agent/ (its tasks), builds/ (embedded)
cmd/nav-collector/    the collector binary (Linux; standard library only)
modules/netfs/        NFS client mounts (and later servers, SMB and Samba)
pkg/netfs/            network file system model; mountinfo, mountstats, fstab and kernel log parsers
modules/kubernetes/   Kubernetes clusters
modules/all/          blank-imports every built-in module
docs/                 design and user docs
examples/             sample inventory files
```

`pkg/` is the public library surface; `internal/` holds the front ends.

## Module model

Modules are compiled in and register themselves with a registry from an
`init()` function. `modules/all` blank-imports every built-in module, and
`cmd/nav` imports `modules/all`. This keeps the binary static, makes
modules type-checked against the core, and avoids the platform and version
coupling of Go's `plugin` package.

Every module implements `module.Module`:

```go
type Module interface {
    Info() Info // name, description, supported kinds and platforms
}
```

Capabilities are optional interfaces, detected by type assertion:

| Interface    | Method                                   | Purpose                                  |
|--------------|------------------------------------------|------------------------------------------|
| `Discoverer` | `Discover(ctx, env) ([]inventory.Target, error)` | Find new targets (e.g. cluster nodes, LLDP neighbours) |
| `Collector`  | `Collect(ctx, env) (*Facts, error)`      | Gather read-only facts                    |
| `Checker`    | `Check(ctx, env) ([]CheckResult, error)` | Evaluate health / compliance checks       |
| `Mapper`     | `Map(ctx, env) (*topology.Observations, error)` | Report neighbours, FDB, ARP, VLANs and routes for the map |
| `Applier`    | `Plan(ctx, env, desired)` / `Apply(ctx, env, plan)` | Compute a diff, then apply it   |

`Info` declares which target kinds (`host`, `switch`, `cluster`) and platforms
(`linux`, `routeros`, `kubernetes`) the module supports. The engine only runs
a module against targets it supports.

`module.Env` is what a module receives: the target, a lazily dialled exec
transport (so API-only modules such as Kubernetes never open SSH), and a
logger. Modules never read global state or flags.

### Adding a module

1. Create `modules/<name>/` with a type that implements `Module` and any
   capability interfaces.
2. Call `module.Register(New())` from `init()`.
3. Add a blank import to `modules/all/all.go`.
4. Add fixture-based tests under `modules/<name>/testdata/`.

## Core data model

```
Inventory
 ├─ Defaults (timeout, transport, credentials ref)
 └─ Targets[]
     ├─ Name, Kind (host|switch|cluster), Platform
     ├─ Address, Port, Transport (local|ssh|api|kubeconfig)
     ├─ Credentials (reference, never a secret)
     ├─ Kubeconfig, Context (clusters)
     ├─ Groups[], Labels{}
     └─ Vars{} (module-specific settings)
```

Results are typed and shared by the CLI, TUI and reports:

- `Facts`: module, target, timestamp, `map[string]any` data. Modules document
  their keys; well-known keys (hostname, os, version, interfaces) are
  normalised so reports can compare across vendors.
- `CheckResult`: ID, module, target, status (`pass`, `warn`, `fail`,
  `error`, `skip`), message, details.
- `Plan` / `Change`: resource, action (create/update/delete), before, after.
- `engine.Result`: per target and module, with facts, checks, error and
  duration. Partial failure is normal: one unreachable switch does not fail
  the whole run.

Interfaces (`Interface`, `Neighbor`, `Node`, `Pod`…) become typed structs
inside facts as modules mature; the generic map keeps the scaffold flexible.

## Transports

| Transport   | Used by                | Notes |
|-------------|------------------------|-------|
| `local`     | Linux (localhost)      | `sh -c` via `os/exec` |
| `ssh`       | Linux, RouterOS        | `golang.org/x/crypto/ssh`, key, agent and password auth, known_hosts verification, connection reuse per target |
| RouterOS API| MikroTik               | RouterOS v7 REST (`/rest/...`) over HTTPS first; SSH CLI (`/export`, `/interface print`) as fallback for v6 |
| kubeconfig  | Kubernetes             | `client-go` with the target's kubeconfig and context; no exec transport |
| gNMI/NETCONF, NX-API, eAPI | later vendors | Same `Env` pattern, new transport packages |

Exec transports implement:

```go
type Transport interface {
    Run(ctx context.Context, cmd string) (Result, error)
    Close() error
}
```

The `fixture` transport replays recorded command output from `testdata/`, so
every module can be tested without hardware.

### SSH

`transport.SSH` is a connection pool built on `golang.org/x/crypto/ssh`.
The CLI creates one pool per run and passes `transport.NewDialer(pool)` to
the engine.

- **Reuse:** one connection per user, address and credentials reference.
  Each `Run` is a new session on that connection, so the modules and
  commands for a target share one handshake. Sessions per connection are
  capped (`max_sessions`, default 8, below OpenSSH's default of 10).
  Keepalives (default 30s) detect dead connections, and a `Run` on a dropped
  connection redials once.
- **Host keys:** verified against `known_hosts`, never skipped:
  `--known-hosts`, then `defaults.ssh.known_hosts`, then in a project the
  site's own `known_hosts`, else `~/.ssh/known_hosts`. An unknown host fails
  with its fingerprint and a hint (`nav known-hosts add` in a project,
  `ssh-keyscan` otherwise); a changed key fails with a mismatch error. The client only offers host key algorithms that `known_hosts` holds
  for the host, so a server with several key types still verifies.
- **Auth:** see Credentials. Passwords go through both the `password` and
  `keyboard-interactive` methods (PAM setups often allow only the latter);
  keyboard-interactive answers only echo-off questions, and only once, so a
  password is never sent in reply to a visible prompt or an OTP request.
- **Unix sockets:** `DialUnix` (`transport.UnixDialer`) forwards a stream
  to a unix socket on the target over the pooled connection with OpenSSH's
  `direct-streamlocal@openssh.com`, as the login user. The container module
  reads Docker and Podman this way. sshd refuses it when
  `AllowStreamLocalForwarding` or `DisableForwarding` says no.
- **Timeouts:** `connect_timeout` (default 10s) bounds TCP connect plus
  handshake, and the engine's per-target context bounds everything. When a
  context ends mid-command the session is sent `SIGKILL` and closed.
- **Cross-platform:** the agent is `$SSH_AUTH_SOCK` on macOS and Linux, and
  the Windows OpenSSH agent pipe `\\.\pipe\openssh-ssh-agent` on Windows
  (or any pipe or socket named by `SSH_AUTH_SOCK`, which also covers Pageant
  0.75+ and its OpenSSH-compatible pipe). Paths come from
  `os.UserHomeDir`, and `~` is expanded in configured paths.

Inventory settings live under `defaults.ssh`:

```yaml
defaults:
  transport: ssh
  ssh:
    port: 22
    known_hosts: [~/.ssh/known_hosts]
    connect_timeout: 10s
    keepalive: 30s
    max_sessions: 8
```

`--known-hosts` and `--ssh-connect-timeout` override them for a run.

Tests use `pkg/transport/sshtest`, an in-process SSH server that answers
commands from a handler, so the SSH path is tested end to end without hosts.

## CLI

Built with Cobra. Global flags: `--inventory/-i` (or `NAVIGATOR_INVENTORY`),
`--output/-o table|json|yaml`, `--concurrency`, `--timeout`.

Targeting flags on every command that touches targets: `--target/-t name`
(repeatable), `--group/-g`, `--selector/-l key=value,...`, `--module/-m`.

```
nav version
nav modules list
nav inventory list   [-l role=leaf]
nav collect          [-g lab] [-m linux]
nav check            [-l site=dc1]          # exit 2 on fail/error
nav discover         [-t seeds] [--scope cidr] [--depth N] [--write]
nav map              [--rescan] [-o text|dot|mermaid|csv|...]
nav map links | check
nav plan / apply     (planned)
nav project          list | add | use | show | remove
nav site             list | add | use | default | remove
nav baseline         save | list | show | delete
nav diff             <from> [<to>]          # exit 2 on drift
nav map diff         [<from> [<to>]]
nav runs list
nav known-hosts      list | add | import | remove
nav report           (planned: markdown, html)
nav tui              inventory, facts, checks and saved map views
nav completion       bash|zsh|fish|powershell
```

Exit codes: `0` success, `1` usage or runtime error, `2` one or more checks
failed, a target errored, or `nav diff` / `nav map diff` found drift.

## TUI

Built with Bubble Tea, Bubbles and Lip Gloss, in `internal/tui`. The TUI
holds no collection or check logic: it talks to a `tui.Backend` that
`internal/cli` implements with the same code paths as `nav collect`,
`nav check` and `nav map check`, so the two front ends cannot drift. It is
read-only: collect and check are read-only operations, and the map view
draws saved snapshots without contacting anything.

Views (keys `1`-`5`). The header names the current project and site.

- **Inventory**: the selected targets, filtered with `/` (words match name,
  address, kind, platform, transport or group; `key=value` matches labels),
  with the target's settings, vars, the modules that handle it and its
  latest collect and check status.
- **Facts**: facts per target after `c` (selected) or `C` (every listed
  target), flattened like `nav collect`, with `f` to filter keys and values.
- **Checks**: results across targets after `r` / `R`, worst first, plus the
  topology checks from the latest snapshot as in `nav check`; `s` cycles
  all, warn+fail and fail, `t` shows the selected target only, and the
  selected row's details show below.
- **Map**: the network's latest saved snapshot as the `nav map` tree, the
  links table or the topology findings (`v`), per network (`n`), with
  hosts listed on `H`.
- **Drift**: the site's baselines; `enter` diffs the selected one with the
  latest saved runs and maps (contacts nothing), `d` with the targets now
  (the read-only collect and check of `nav diff`).

Password prompts (SSH, sudo, SNMP) appear inside the TUI with the input
hidden, one at a time; esc skips one and fails that run. Esc also cancels a
running collect or check. The bottom line always shows the equivalent CLI
command, which keeps the two in sync and teaches scripting.

Later: a navigable, collapsible map tree with a device detail pane, a plan
view with apply behind a confirmation, switching project or site inside
the TUI, and report preview and export.

## Inventory and targeting

The inventory is a YAML file (`navigator.yaml` by default). Targets have
groups and labels; selectors match labels with AND semantics
(`role=leaf,site=dc1`). Discovery (Kubernetes nodes, LLDP neighbours from
RouterOS) can propose new targets, written to the inventory only on request.
Network scanning, discovery and topology maps are designed in
[network-discovery.md](network-discovery.md).

See `examples/inventory.yaml`.

### Access profiles

Sites mostly reach every device of one type the same way, so how nav
logs in is set once per device type in named access profiles under
`access:`, not on every target:

```yaml
access:
  linux:
    match: {platform: linux}        # kind, platform, groups (any), labels (all)
    user: ops
    credentials: agent
    become_credentials: keyring:ops-sudo
  routeros:
    match: {platform: routeros}
    transport: ssh                  # binds: applies only to ssh targets
    user: nav-ro
    credentials: file:~/.ssh/nav
    discover: true                  # nav discover may log in with it
  snmp-ro:
    match: {platform: snmp}
    transport: snmp
    credentials: keyring:snmp-ro    # the community, a reference
    vars: {snmp_version: 2c}
```

A profile sets any of `transport`, `port`, `user`, `credentials`,
`become_credentials`, `timeout`, `kubeconfig`, `context` and `vars`
(merged key by key). For each value, highest first: the target's own
field, profiles the target names in `access: [name...]`, profiles matched
by group or label, by platform, by kind, then `defaults`. Two profiles of
one rank that set a value differently are an error naming both, except
`transport`, where the profile for `defaults.transport` wins (so
`routeros` over ssh and `routeros-api` over api can sit side by side and a
target picks api with `transport: api`). A profile with `transport` set
applies only to targets with that transport.

Safety rules carry over: secrets in profiles must be references (a value
that is not `agent`, `password`, `file:`, `keyring:` or `env:` is refused
at load), and an SNMP target takes `user`, `port`, `credentials` and
`*_credentials` vars only from itself and from profiles whose transport is
`snmp`, never from `defaults` or other profiles, so an SSH password never
goes out as a community.

`nav inventory show [target...]` prints every effective value with where
it came from (`target`, `defaults`, or `access <name> (<why it matched>)`),
the TUI's inventory detail shows the same next to each value, and
`nav inventory access` lists the profiles with the targets each applies to.

Discovery uses the same profiles. A profile with `discover: true` is tried
on new devices its match selects, before that platform's
`discovery.credentials` (which may also name profiles as `access:<name>`);
SNMP profiles with `discover: true` (v1/v2c) feed the sweep's sysDescr
probe. A profile without `discover: true` never logs in to a device that is
not in the inventory. `nav discover --write` writes only what the profiles
and defaults would not supply: a device mapped with a profile that matches
it anyway gets no login fields, only a `# credentials: from access <name>`
comment.

## Credentials

Secrets never live in the inventory. `credentials` is a reference resolved at
run time:

- Empty (the default for SSH): keys from the SSH agent, then the default
  identity files (`~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa`).
- `agent`: SSH agent keys only.
- `file:<path>`: one SSH private key file. Passphrase-protected keys are
  rejected with a hint to load them into the agent instead, because Navigator
  never prompts for or stores passphrases.
- `password`: prompt on the terminal, echo off, once per user and address,
  before the run starts (so prompts never interleave or eat into timeouts).
  `--ask-pass` on `collect` and `check` applies this to every selected SSH
  target. With no terminal the target fails with a hint to use the keyring.
- `keyring:<name>`: the password stored under service `navigator`, account
  `<name>`, in the OS keyring (macOS Keychain, Secret Service on Linux,
  Windows Credential Manager) via `github.com/zalando/go-keyring`. Store it
  with `nav keyring set <name>` (prompts twice, or `--stdin`) and remove it
  with `nav keyring delete <name>`.
- `env:<VAR>` for CI, for API transports (later).
- `vault:<path>` for HashiCorp Vault (later).

`become_credentials` (per target, in an access profile or in `defaults`) says where the sudo
password comes from when a module needs root, with the same sources:
`password` (prompt, or `-K/--ask-become-pass` for every selected SSH
target), `keyring:<name>`, or `ssh` to reuse the login password (only when
that itself came from a prompt or the keyring). Empty means passwordless
sudo, run as `sudo -n` so it fails instead of hanging. With a password,
nav validates it once per connection with `sudo -S -v` while other
commands wait, so a wrong password costs one failed attempt rather than one
per command (PAM faillock on RHEL locks accounts after a few). Each command
then runs as `sudo -S -p '<private prompt>' -- sh -c 'exec </dev/null; <cmd>'`
with the password on stdin: the password reaches only sudo, never a command
line, the command's stdin, a result or an error, and the prompt is stripped
from stderr. A rejected password, `requiretty`, or missing sudo rights fail
just the root-only sections with a clear reason; a timeout during
validation is retried on the next command.

Passwords are held in memory for the pool's lifetime so a redial does not
prompt again; a rejected password is dropped. The SSH transport reports
`env:` and `vault:` as unsupported.

Kubernetes uses whatever auth the kubeconfig context defines.

## Linux module

Everything is read-only, runs as the login user, and works the same on
RHEL-family (Rocky, Alma, CentOS Stream, Fedora) and Debian-family (Debian,
Ubuntu) hosts. It relies on tools both ship by default: iproute2 (`ip -j`,
`ss`), util-linux (`lsblk -J`, `lscpu`), coreutils `df`, `getent` and
systemd. The core facts (hostname, kernel, CPUs, load, memory, uptime) are
required; every other section is best effort, so a missing tool or a
permission error drops that section and records why under `unavailable`.
Commands run concurrently on one connection, about two seconds for a full
collection on a LAN host.

| Fact | Source |
|------|--------|
| `os` (id, version, family `rhel`/`debian`/...) | `/etc/os-release` |
| `cpu`, `virtualization`, `selinux`, `time` (timezone, NTP sync) | `lscpu`, `systemd-detect-virt`, `getenforce`, `timedatectl show` |
| `packages` (manager, count) | `rpm -qa --nodigest --nosignature` or `dpkg-query`, picked by OS family |
| `services` (system state, running, failed, enabled) | `systemctl` |
| `block_devices`, `filesystems` (space, inodes, mount options; local file systems only, so a hung NFS or SMB mount cannot hang nav) | `lsblk -J -b`, `df -PT -l`, `df -Pi -l`, `/proc/mounts` |
| `users` (accounts in UID_MIN..UID_MAX plus root, admins in wheel/sudo, sessions) | `getent`, `/etc/login.defs`, `who` |
| `network.interfaces` (kind, state, MTU, MAC, addresses, speed, counters) | `ip -j -d -s addr`, `/sys/class/net/*/speed` |
| `network.bonds`, `vlans`, `bridges` | `ip -d` link info (mode, LACP rate, member MII state, VLAN id and parent), plus LACP state from `/proc/net/bonding` (member aggregated, partner system and key) |
| `network.routing` (tables and VRFs, BGP peers, OSPF instances, areas, interfaces, neighbours) | `ip -j -d link show type vrf`; FRR through `vtysh -c 'show ... json'` or BIRD through `birdc -r` (restricted, read-only) when their unit is active |
| `network.routes`, `default_gateways` | `ip -j route` (v4 and v6, multipath) |
| `network.dns` | `/etc/resolv.conf`, plus `resolvectl dns` behind systemd-resolved |
| `network.firewall` | active backend (firewalld, ufw, nftables), and its rules with root |
| `network.listening` | `ss -H -tulnp` |
| `network.manager` | NetworkManager, systemd-networkd or ifupdown |

Firewall rules and other users' socket owners need root. With
`vars.sudo: true` or any `become_credentials`, those commands run through
sudo (see Credentials), and so do `vtysh` and `birdc`, which need root or
the `frrvty`/`bird` group. Checks: `linux.load`,
`linux.memory`, `linux.filesystems` (space or inodes over `fs_warn_pct`
85 / `fs_fail_pct` 95, or `/`, `/var`, `/home`, `/tmp` read-only),
`linux.services` (warn on failed units), and `linux.bgp`, `linux.ospf`
and `linux.bonds` from `pkg/netcheck` (see the MikroTik module).

Network misconfiguration checks (`modules/linux/netcheck.go`), all
read-only; thresholds come from vars, so an access profile can set them
for every Linux host:

| Check | Fails / warns when | Vars |
|-------|--------------------|------|
| `linux.default-route` | fail: the gateway is outside every subnet on its interface (and the route is not `onlink`), is the host's own address, sits on a down interface, or its neighbour entry is FAILED/INCOMPLETE. warn: no IPv4 default route, two defaults share the lowest metric, the gateway answers neither ping nor ARP | `net_require_default_route` (true), `net_probe_gateway` (true: two pings per gateway, then the neighbour table again) |
| `linux.addresses` | fail: one address on two interfaces. warn: subnets on different interfaces overlap. Per VRF; /32 and /128 never overlap | |
| `linux.links` | fail: an interface with addresses is up with no carrier. warn: addresses on an admin-down interface, a bridge port with no link, half duplex, a NIC (or bond member) below the minimum speed. Spare NICs nothing uses are not judged; bond members' link state is `linux.bonds` | `net_min_speed_mbps` (1000, 0 off) |
| `linux.mtu` | fail: a VLAN (any stacked link) above its parent's MTU, a bridge above its smallest port. warn: bond member differs from the bond, bridge ports differ, an addressed interface differs from the expected MTU | `net_expected_mtu` (0 off) |
| `linux.if-errors` | warn: errors over the threshold of packets (CRC counts shown), errors or carrier errors rising between two counter reads, collisions; drops only when a drop threshold is set (Linux counts frames for unknown protocols as drops) | `if_error_warn_pct` (0.1), `if_drop_warn_pct` (0 off), `net_counter_sample_s` (2, 0 off, at most 30) |
| `linux.dns` | fail: no nameserver, a systemd-resolved stub with no upstreams, every resolver silent, `net_dns_test_name` not resolving. warn: some resolvers silent or answering SERVFAIL/REFUSED, more than three nameservers, a `.local` search domain (mDNS), duplicate or more than six search domains, both `domain` and `search` lines | `net_dns_probe` (true), `net_dns_test_name` |
| `linux.hostname` | fail: the FQDN resolves to an address the host does not have. warn: it resolves only to loopback (Debian's 127.0.1.1), or not at all | |
| `linux.rp-filter` | warn: addresses in different subnets on two or more interfaces, strict `rp_filter` (1) on one, and no policy routing rules | |
| `linux.ip-forwarding` | warn: forwarding on with nothing to explain it (FRR/BIRD, container, VM or overlay networks, WireGuard), or differing from `net_expect_forwarding` | `net_expect_forwarding` |
| `linux.nm-drift` | warn (NetworkManager hosts only): an Ethernet, bond, VLAN or bridge device "connected (externally)", that is configured by hand and lost on reboot, or stuck connecting | |

`net_ignore_interfaces` (names or shell patterns) leaves interfaces out of
all of them. The DNS probe needs neither dig nor nslookup: bash sends one
SOA query (`.`, or `net_dns_test_name`) over `/dev/udp` and reads the
reply's flags. Checks that join a server with its switch port and the
cross-device duplicate address check run on the saved map
(`topology.host-vlan-mismatch`, `topology.host-mtu-mismatch`,
`topology.duplicate-ip`; see docs/network-discovery.md).

Tests replay recorded output through the in-process SSH server
(`pkg/transport/sshtest`): `modules/linux/testdata/rocky10` was recorded from
a Rocky Linux 10 VM, and `debian12` describes a Debian host with an LACP
bond, VLANs, a bridge, systemd-resolved and ufw. Record another host with
`NAV_RECORD_TARGET=user@host NAV_RECORD_DIR=testdata/<name> go test -run
TestRecordFixtures ./modules/linux`.

## MikroTik module

Read-only on every path: REST `GET`s, or `print`/`get` commands over SSH.
The target's `transport` picks the path:

- `api`: the RouterOS v7 REST API (`/rest/...`) over HTTPS. Credentials are
  `keyring:<name>` or `env:<VAR>` with the target's `user`. RouterOS
  certificates are usually self-signed, so pin one with
  `vars.tls_fingerprint` (SHA-256 of the certificate, hex), trust a CA with
  `vars.tls_ca_file`, or, last resort, `vars.tls_insecure: true`. Plain
  HTTP needs `vars.rest_scheme: http` and sends the password in clear on
  every request, so it is never chosen automatically. A device without
  `/rest` (v6) fails with a hint to use `ssh`.
- `ssh`: the CLI over the shared SSH pool, for any release. On v7.13+ each
  menu is read as JSON with `:put [:serialize to=json [<menu> print detail
  as-value]]` (one-item menus with `get`); older releases, including v6,
  fall back to `print terse` and `print` key/value output. RouterOS turns
  off SSH password login for a user as soon as that user has an SSH key
  (unless `/ip ssh always-allow-password-login=yes`), so use the key.

Menus are read one at a time to keep polling light on production switches.
A router holding more BGP prefixes than `vars.max_routes` (default 20000)
is read without its BGP routes, so a full-table router is never asked for
every route; the counts still come from the sessions.
`/system/identity` and `/system/resource` are required; every other menu is
best effort and a missing one is listed under `unavailable`.

| Fact | Source |
|------|--------|
| `identity`, `version`, `channel`, `uptime_seconds`, `board`, `cpu`, `memory`, `storage` | `/system/identity`, `/system/resource` |
| `model`, `serial`, `firmware` | `/system/routerboard` |
| `health` (temperatures, fans, PSUs) | `/system/health` |
| `interfaces` (type, MAC, MTU, running, counters, link downs, errors; negotiated speed and duplex over SSH on v7) | `/interface` (+ `print stats-detail`, `/interface ethernet print stats` and `/interface ethernet monitor <running ports> once` over SSH) |
| `bonds` (mode, LACP rate, hash policy, members with link, aggregation and LACP partner) | `/interface/bonding`, plus `monitor-slaves ... once` over SSH on v7 |
| `bridges`, `bridge_ports` (PVID, frame types, STP role and forwarding state, HW offload), `vlans` | `/interface/bridge`, `/interface/bridge/port`, `/interface/bridge/vlan` |
| `interface_lists` | `/interface/list`, `/interface/list/member` |
| `addresses`, `routes` (protocol, ECMP, table, VRF), `default_gateways` | `/ip/address`, `/ip/route`, `/ipv6/route` |
| `routing.tables` (route and ECMP counts, VRF members) | `/routing/table`, `/ip/vrf` |
| `routing.bgp` (AS numbers, state, uptime, prefixes received) | `/routing/bgp/connection` and `/routing/bgp/session` (v7), `/routing/bgp/peer` (v6) |
| `routing.ospf` (instances, areas with LSA counts, interfaces, neighbours) | `/routing/ospf/instance`, `area`, `interface`, `neighbor`, `lsa` |
| `discovery`, `neighbors` (MNDP, LLDP, CDP; one entry per neighbour with every protocol that heard it) | `/ip/neighbor/discovery-settings`, `/ip/neighbor` |
| `bridge_hosts` (FDB), `arp` | `/interface/bridge/host`, `/ip/arp` |
| `links` | the links this device alone supports, with confidence labels (see [network-discovery.md](network-discovery.md)) |

The module also implements `Mapper` (the same data as
`topology.Observations`) and `Discoverer` (MikroTik neighbours with an IPv4
address become proposed switch targets). Checks: `mikrotik.cpu`,
`mikrotik.memory`, `mikrotik.storage` (free space, `*_warn_pct` /
`*_fail_pct`), `mikrotik.health` (temperature over `temp_warn_c` 70 /
`temp_fail_c` 85, PSU or fan state not ok), `mikrotik.firmware`
(RouterBOARD firmware behind RouterOS), `mikrotik.interface-errors` (errors
over `if_error_warn_pct` 0.1% of packets), `mikrotik.discovery-on-wan` and
`mikrotik.loop` (the device hears itself or learns its own MAC on a port),
and the shared routing checks: `mikrotik.bgp` (an enabled peer not
established), `mikrotik.ospf` (a neighbour not Full; DROther pairs in
2-Way pass) and `mikrotik.bonds` (a member down, a LACP member not
aggregated, members seeing different partners, or fewer than min-links).
RouterOS v7 does not count advertised prefixes per session, so
`prefixes_sent` is left empty there. Routing and bond state on switch1 is
empty, so those parsers are tested against records written from the
RouterOS formats.
CPU load is sampled while nav is logged in, and an SSH session costs a small
switch CPU, so a brief spike can show as a warning.

Tests replay `modules/mikrotik/testdata/crs328`, recorded from a
CRS328-24P-4S+ on RouterOS 7.24.2 with MACs, serials and IPv6 addresses
replaced, through the in-process SSH server and an `httptest` REST server.
Record another device with `NAV_RECORD_TARGET=user@host
NAV_RECORD_DIR=testdata/<name> go test -run TestRecordFixtures
./modules/mikrotik` (print commands only).

## Concurrency and timeouts

The engine fans out over `targets × modules` with a bounded worker pool
(`--concurrency`, default 8) and a per-target timeout (`--timeout`, default
30s) through `context.Context`. Results stream back and are sorted by target
and module for stable output. Errors are captured per result, never abort the
run, and are summarised at the end.

## Config safety

Apply is always a two-step flow:

1. **Plan:** the module reads current state and produces a `Plan` with a
   human-readable diff. `nav plan` stops here (dry run).
2. **Apply:** take a backup (RouterOS `/export`, Kubernetes object YAML,
   Linux file copies), apply, verify, and roll back automatically if verify
   fails. RouterOS also supports safe mode, so a lost session reverts changes.

Every apply writes an audit entry (who, when, target, plan hash, result) to
`~/.local/state/navigator/audit.log` as JSON lines. Backups go to
`~/.local/state/navigator/backups/<target>/<timestamp>`.

## Output and reports

`pkg/output` renders any result as a table (`text/tabwriter`), JSON or YAML.
Table output is for people; JSON and YAML are stable for scripts and CI.
Reports (`nav report`) render collected facts and check results to
Markdown and HTML through `text/template` and `html/template`.

## Projects and sites

Navigator is used by teams and consultants across many customers, so data
is kept apart by **project** (a customer or engagement) and **site** (a
location or network of it). `pkg/workspace` lays them out under the state
directory:

```
<state>/context.yaml                          nav project use
<state>/scans/ runs/ baselines/               the default project
<state>/projects/<p>/project.yaml
<state>/projects/<p>/sites/<s>/site.yaml
<state>/projects/<p>/sites/<s>/navigator.yaml the site's inventory
<state>/projects/<p>/sites/<s>/{scans,runs,baselines}/
```

The state directory is `$XDG_STATE_HOME/navigator` or
`~/.local/state/navigator` on Linux and macOS and
`%LocalAppData%\navigator` on Windows; `--state-dir` or
`NAVIGATOR_STATE_DIR` moves it. A project's `dir:` (`nav project add
--dir`) keeps its sites elsewhere, and a site's `inventory:` (`--inventory`)
uses an inventory file in place, such as a git checkout.

Selection, strongest first: `--project`/`--site`, `NAVIGATOR_PROJECT`/
`NAVIGATOR_SITE`, then the saved context. A site alone applies to the
project of the next source down; a project alone uses its default site.
With no project, nav behaves as it always has (the **default project**):
`-i`, `NAVIGATOR_INVENTORY` or `./navigator.yaml`, and the built-in
localhost when there is none, with data straight under the state
directory, so existing saved maps keep working. Inside a project, `-i` and
`NAVIGATOR_INVENTORY` still pick the inventory file (nav notes it), but
data is saved to the selected site.

Separation:

- Names are lowercase letters, digits, `-` and `_`, so a name is always
  one directory and never collides on a case-insensitive file system.
- Maps, runs and baselines are read and written only in the selected
  site; nav never looks across sites or projects.
- Inventories still hold only credential references. `keyring:<name>`
  reads the keyring service `navigator/<project>` inside a project
  (`navigator` in the default project), and `nav keyring set` writes there,
  so one customer's stored password is never tried on another's device.
  `shared_keyring: true` in `project.yaml` (`--shared-keyring`) opts out.
- Files are written `0600` in `0700` directories.

- SSH host keys: each site has its own `known_hosts`, and a project site
  never reads `~/.ssh/known_hosts` (unless its inventory sets
  `defaults.ssh.known_hosts`), because customers reuse the same private
  addresses and one customer's 10.0.0.1 must never vouch for another's.
  `nav known-hosts list` shows what is trusted; `add` fetches a key without
  logging in, shows the fingerprint and asks (`--yes` skips the question),
  skips a key already trusted and refuses one that changed; `import` copies
  the keys `~/.ssh/known_hosts` already holds for the site's SSH targets
  (hashed lines too); `remove` forgets a host.

## Baselines and drift

`pkg/drift` saves and compares **states**. A state has up to four
sections: `config` (the targets as resolved from the inventory), `facts`
(collect results), `checks` (check results, including the topology checks
from the latest map, as `nav check` runs them) and `map` (the latest saved
snapshot of each network). A section a state did not capture is null and
never compared, so a check-only run compared with a baseline compares
checks only.

- `nav baseline save <name>` collects and checks the selected targets
  (read-only) and stores the state with the latest saved maps as
  `baselines/<name>.json` (`nav.baseline/v1`). `--only` limits the
  sections, `--replace` overwrites.
- `nav collect --save` and `nav check --save` store runs as
  `runs/<time>-<op>.json` (`nav.run/v1`); `nav runs list` lists them.
- `nav diff <from> [<to>]` compares a baseline, `latest` (the latest saved
  runs and maps with the inventory now), `live` (read the targets now; the
  default `<to>`) or a file. Against `live`, the baseline's targets are read
  again unless a selection is given, and only the sections the baseline
  has are read.
- `nav map diff` compares two map snapshots, by default the latest with the
  one before.

Changes are `added`, `removed` or `changed`, per section, target and item:
fact keys flattened as in `nav collect` (`linux:system.kernel`), check IDs
whose status changed (`--messages` also reports message-only changes),
target fields, and map devices (by ID, with their role, vendor, model,
version, serial and addresses) and links (by their two ends, with kind,
confidence and VLANs). A target that errored on either side reports the
error, not every fact as removed. Volatile fact keys (uptime, counters,
usage, load) are left out unless `--all`; `--ignore` and the inventory's
`drift.ignore` leave out more. Table, JSON and YAML output; exit code 2
on drift. The same comparison will power plan output.

## Testing

- Unit tests per package with the standard library `testing` package.
- Module tests use `pkg/transport/fixture` with recorded output in
  `testdata/`, and later `client-go`'s fake clientset and an `httptest`
  RouterOS REST server.
- CLI smoke tests run the Cobra root command against example inventories.
- Optional integration tests (build tag `integration`) against a kind cluster
  and a RouterOS CHR VM.

## Tooling and packaging

- `make build | test | lint | fmt | tidy`.
- `golangci-lint` v2 config in `.golangci.yml`.
- GitHub Actions CI on pushes and pull requests to `develop` and `main`:
  tests on Ubuntu, macOS and Windows, cross-builds for every release
  platform, and lint for each target OS.
- Versioning through `-ldflags` into `internal/version`; semver tags.
- goreleaser for Linux, macOS and Windows (amd64, arm64): tar.gz archives,
  zip on Windows, and checksums.
- Shell completion through Cobra's `completion` command.

## MVP roadmap

| Step | Scope | Status |
|------|-------|--------|
| 1 | Core module interfaces and registry | scaffolded |
| 2 | Inventory model, loader, selectors | scaffolded |
| 3 | Engine fan-out with timeouts and partial failure | scaffolded |
| 4 | Local exec transport and fixture transport | scaffolded |
| 5 | Linux diagnostic module (collect and check) | done: system, storage, users, network; local and SSH |
| 6 | CLI with table/JSON/YAML output | scaffolded |
| 7 | SSH transport with agent and known_hosts | done |
| 8 | MikroTik module: REST client, facts, interface and health checks, topology `Mapper` (neighbours, FDB, bridge VLANs, ARP) | done: REST (v7) and SSH (v7 JSON, v6 terse); `pkg/topology` observations and link confidence |
| 9 | Kubernetes module: client-go, node and pod health checks, discovery, nodes as topology devices | stub |
| 10 | Topology model and `nav map` (text, JSON/YAML, DOT, Mermaid, CSV) over inventory targets, topology checks, `nav discover`; see [network-discovery.md](network-discovery.md) | done: merge, snapshots, Linux `Mapper`, `nav map`, `nav map links`, `nav map check` and the `topology.*` checks in `nav check`, `nav discover` with crawl, scope, discovery credentials and `--write` |
| 11 | Basic TUI: inventory, check results and map tree views | done: `nav tui` with Inventory, Facts, Checks and Map views over a CLI-implemented backend, in-TUI password prompts, teatest tests |
| 12 | Network sweep (`nav scan`, `nav discover --range`), OS neighbour tables, identify and OUI, MNDP listener | done: `nav scan`, `nav discover --range` (auto with no inventory) and a starter `navigator.yaml` from `--write`; TCP connect, optional unprivileged ICMP, ARP tables on Linux/macOS/Windows, SSH/HTTP/TLS/rDNS identify, SNMP sysDescr with discovery credentials, MNDP, classification. Not yet: OUI vendors, network identity from the gateway MAC, adaptive timeouts |
| 13 | Plan/apply with backup, rollback and audit log | planned |
| 14 | Projects and sites, baselines, drift and reports (adds `nav map diff`) | in progress: projects and sites with separate data and keyring services, `nav baseline`, `nav diff`, `nav map diff`, saved runs, the TUI Drift view, per-site SSH known_hosts (`nav known-hosts`). Not yet: reports |
| 15 | goreleaser, completions, docs | planned |
| 16 | Container analysis: runtime APIs over SSH, the push-and-run collector, container checks; see [remote-collector.md](remote-collector.md) | in progress: C1 to C3 done (`modules/container` over forwarded sockets or the CLI; `nav-collector` pushed and run once for namespace, DNS and cgroup data, 15 checks; amd64 and arm64 collectors embedded in every release, `nav collector list` and `verify`). C4 and C5 done: containers in `nav map`, MTU to the switch port and subnet overlap through the saved map, Docker firewall rules, a Landlock-confined collector, containerd and CRI-O via crictl, and scanner reports in `container.image-cves`. Kubernetes nodes wait for the Kubernetes phase |
| 17 | NFS and SMB diagnostics: client mounts, NFS servers, CIFS and Samba, cross-target joins; see [network-storage.md](network-storage.md) | in progress: S1 to S4 done (`modules/netfs`: NFS client mounts, NFS servers, SMB mounts and Samba, 33 checks, never touching a mount, plus 7 checks across targets through `module.Joiner` and the saved map, collector tasks for mounts in containers and other namespaces, and opt-in read probes and latency trends): done |
