# Navigator

Navigator (`nav`) is a single Go binary for diagnosing and configuring Linux hosts,
network switches and clusters, with a full CLI and (soon) a TUI over the same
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
Kubernetes is a registered stub. The TUI, apply, drift and
reports come later.

## Quick start

```sh
make build
./bin/nav modules list
./bin/nav check                       # no inventory: checks localhost
./bin/nav collect -o json
./bin/nav inventory list -i examples/inventory.yaml -l site=dc1 --kind switch
```

Global flags: `-i/--inventory` (or `NAVIGATOR_INVENTORY`, default
`./navigator.yaml`), `-o/--output table|json|yaml`, `--concurrency`,
`--timeout`, `-v`.

Targeting: `-t/--target`, `-g/--group`, `-l/--selector key=value,...`,
`--kind`, and `-m/--module` for `collect` and `check`.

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

Root-only facts (firewall rules, socket owners) use sudo when a target sets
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
