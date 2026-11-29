# Command reference

Every `nav` command, with its options. `nav <command> --help` prints the
same from nav itself.

- [Options every command takes](#options-every-command-takes)
- [Picking targets](#picking-targets)
- Setup: [init](#nav-init), [project](#nav-project), [site](#nav-site),
  [inventory](#nav-inventory), [keyring](#nav-keyring),
  [known-hosts](#nav-known-hosts)
- Reading: [check](#nav-check), [collect](#nav-collect), [ntp](#nav-ntp),
  [tui](#nav-tui)
- Network: [scan](#nav-scan), [discover](#nav-discover), [map](#nav-map)
- Over time: [baseline](#nav-baseline), [diff](#nav-diff), [runs](#nav-runs)
- Containers: [container](#nav-container), [collector](#nav-collector)
- Other: [modules](#nav-modules), [version](#nav-version),
  [completion](#nav-completion)
- [Exit codes](#exit-codes) and [environment variables](#environment-variables)

## Options every command takes

| Option | Default | Does |
|--------|---------|------|
| `-i, --inventory <file>` | `$NAVIGATOR_INVENTORY`, the site's inventory, or `./navigator.yaml` | the inventory file |
| `-o, --output <format>` | `table` | `table`, `json` or `yaml` (`nav map` also `text`, `dot`, `mermaid`, `csv`) |
| `--project <name>` | `$NAVIGATOR_PROJECT` or `nav project use` | the project to work in |
| `--site <name>` | `$NAVIGATOR_SITE`, the current or default site | the site of the project |
| `--state-dir <path>` | `$NAVIGATOR_STATE_DIR`, `~/.local/state/navigator`, `%LocalAppData%\navigator` | where nav keeps projects, maps, runs and baselines |
| `--concurrency <n>` | `8` | devices read at once |
| `--timeout <duration>` | `30s` | time limit for the whole run on each device |
| `--ssh-connect-timeout <duration>` | `10s` | time limit for an SSH connect and handshake |
| `--known-hosts <file>` | the site's own, or `~/.ssh/known_hosts` | SSH known_hosts files to use |
| `-v, --verbose` | off | log what nav does to stderr |

## Picking targets

Commands that read devices take these. They combine.

| Option | Picks |
|--------|-------|
| `-t, --target <name>` | a target by name (repeatable) |
| `-g, --group <name>` | every target in a group (repeatable) |
| `-l, --selector key=value,...` | targets whose labels match all of these |
| `--kind host\|switch\|cluster` | targets of a kind |
| `-m, --module <name>` | only this module (repeatable): `linux`, `mikrotik`, `snmp`, `container`, `netfs` |
| `-k, --ask-pass` | ask for SSH passwords and use password login for every selected SSH target |
| `-K, --ask-become-pass` | ask for sudo passwords for every selected SSH target, and let modules use sudo |

## nav init

Set up a project and site step by step: networks to sweep, device types
and their logins, a gentle sweep, host keys, then a first check saved as
baseline `day0`. See [Getting started](../getting-started.md#3-run-the-setup-wizard).

```sh
nav init
nav init --edit                          # change the current site
nav --project acme --site hq init --edit
nav init --save-answers acme-hq.yaml
nav init --answers acme-hq.yaml          # replay without questions
```

| Option | Does |
|--------|------|
| `--edit` | change the current (or `--project`/`--site`) site instead of creating one |
| `--answers <file>` | replay an answers file instead of asking ([example](../../examples/init-answers.yaml)) |
| `--save-answers <file>` | write your answers (references only, never secrets) |
| `--accessible` | plain line-by-line prompts for screen readers and simple terminals |

## nav project

Projects keep customers apart. See [Projects and sites](../guides/projects-and-sites.md).

| Command | Does |
|---------|------|
| `nav project add <name>` | create a project and its first site |
| `nav project list` | list projects; `*` marks the current one |
| `nav project show` | which project, site, inventory, data directory and keyring this command line uses |
| `nav project use [<name>]` | make a project current (`--site` picks the site, `--none` goes back to the default project) |
| `nav project edit [<name>]` | change a site step by step (as `nav init --edit`) |
| `nav project remove <name>` | delete a project and everything saved in it (`--yes` skips the warning) |

`nav project add` options:

| Option | Does |
|--------|------|
| `--site <name>` | the first site (default `default`) |
| `--description <text>` | what the project is |
| `--import <file>` | copy this inventory in as the site's `navigator.yaml` |
| `--inventory <file>` | use this inventory where it is (not copied) |
| `--dir <path>` | keep the project's data here instead of the state directory |
| `--shared-keyring` | read `keyring:<name>` from the shared `navigator` service, not the project's own |
| `--use` | make the new project current |

## nav site

| Command | Does |
|---------|------|
| `nav site add <name>` | add a site (`--description`, `--import`, `--inventory`, `--use`) |
| `nav site list` | list the project's sites; `*` marks the current one |
| `nav site use <name>` | make a site current |
| `nav site default <name>` | the site used when none is named |
| `nav site edit [<name>]` | change a site step by step |
| `nav site remove <name>` | delete a site and everything saved in it (not the default site) |

## nav inventory

Alias: `nav inv`.

| Command | Does |
|---------|------|
| `nav inventory list` | list targets (takes the selection options) |
| `nav inventory show [target...]` | each target's effective settings and where each came from; secrets show only as references |
| `nav inventory access` | the access profiles and the targets each applies to |

## nav keyring

Store passwords and SNMP communities in the OS keyring (Keychain,
Credential Manager, Secret Service). Inside a project they go to that
project's own service, `navigator/<project>`.

| Command | Does |
|---------|------|
| `nav keyring set <name>` | ask for a secret and store it (`--stdin` reads it from stdin) |
| `nav keyring delete <name>` | remove it |

## nav known-hosts

Alias: `nav hostkeys`. Each project site keeps its own `known_hosts`; the
default project uses `~/.ssh/known_hosts`.

| Command | Does |
|---------|------|
| `nav known-hosts list` | whether each SSH target's host key is trusted, and where |
| `nav known-hosts add [host[:port]...]` | fetch keys without logging in, show fingerprints, ask before trusting (`-y` trusts all; only on a network you trust) |
| `nav known-hosts import` | copy keys you already trust in `~/.ssh/known_hosts` (`--from <file>` for another file) |
| `nav known-hosts remove <host[:port]>...` | forget a host's keys, after a reinstall |

## nav check

Run health checks. See [Running checks](../guides/checks.md) and the
[check reference](checks.md).

| Option | Does |
|--------|------|
| selection options | which targets and modules |
| `--save` | save the results as a run (for `nav diff latest` and trends) |
| `--network <name>` | the saved map that feeds the topology checks (default `default`) |
| `--no-topology` | leave out the `topology.*` checks |
| `--no-ntp-fleet` | leave out the cross-device `ntp.*` checks |

## nav collect

Read facts without judging them. Takes the selection options and `--save`.

```sh
nav collect -t sw-core-1 -o yaml
```

## nav ntp

Alias: `nav time`. The time checks alone, one row per device; `-o json`
gives every check. See [Time sync](../guides/time-sync.md). Takes the
selection options.

## nav tui

Full-screen terminal UI. See [The terminal UI](../guides/tui.md).

| Option | Does |
|--------|------|
| selection options | narrow the targets listed; `-m`, `-k`, `-K` apply to every collect and check |
| `--network <name>` | the saved map shown first |
| `--ascii` | draw the map with ASCII only |

## nav scan

Sweep address ranges without logging in. See
[Discovery and maps](../guides/discovery-and-maps.md#scanning-a-range).

```sh
nav scan 10.0.10.0/24
nav scan 10.0.10.1-50 --timing cautious
nav scan auto
nav scan 10.0.10.0/24 --snmp keyring:snmp-ro -o json
```

Ranges: a CIDR, a dash range (`10.0.10.1-50`), an address, `auto` (this
machine's subnets) or `auto:<interface>`.

| Option | Default | Does |
|--------|---------|------|
| `--timing` | `balanced` | `cautious` (50/s), `balanced` (200/s) or `aggressive` (1000/s) |
| `--ports` | `22,80,443,8291,8728,8729,445,3389,6443,10250` | TCP ports to try; the first three decide whether a host is up |
| `--icmp` | off | also send one ping per address |
| `--snmp <ref>` | none | SNMP v2c community reference to try for the device description |
| `--no-identify` | off | skip HTTP, TLS and reverse DNS (the SSH greeting is still read) |
| `--no-mndp` | off | do not listen for MikroTik announcements |
| `-y, --yes` | off | sweep more than 4096 addresses without asking |

## nav discover

Map the inventory, follow neighbours inside a scope, save the map, and
propose new targets. Optionally sweep first. See
[Discovery and maps](../guides/discovery-and-maps.md#discovering-new-devices).

```sh
nav discover
nav discover --range 10.0.10.0/24 --timing cautious
nav discover -t switch1 --scope 10.0.10.0/24 --depth 2
nav discover --range auto --write        # no inventory yet: start one
```

| Option | Default | Does |
|--------|---------|------|
| selection options | all targets | the targets to start from |
| `--range <range>` | `discovery.networks.<name>.ranges` | sweep these first (repeatable) |
| `--scope <cidr>` | the swept ranges and the mapped devices' subnets | the only addresses nav may contact (repeatable) |
| `--depth <n>` | `3` | neighbour hops to follow; `0` maps the selected targets only |
| `--network <name>` | `default` | which saved map to file it under, and which `discovery.networks` entry to use |
| `--root <device>` | the default gateway | where the map tree starts |
| `--write` | off | add the proposals to the inventory, after showing them and asking |
| `-y, --yes` | off | do not ask before writing or before large sweeps |
| sweep options | | `--timing`, `--ports`, `--icmp`, `--snmp`, `--no-identify`, `--no-mndp`, as for `nav scan` |

## nav map

Draw the network. With a saved map and no targets named, it draws the
saved map without contacting anything.

```sh
nav map
nav map -g lab --hosts
nav map -o dot | dot -Tsvg > map.svg
nav map -o mermaid > map.md
nav map --save
nav map --rescan
```

| Option | Does |
|--------|------|
| selection options | which devices to read |
| `--save` | save the map as the network's latest snapshot |
| `--rescan` | read the devices even when a saved map exists |
| `--from <file\|latest>` | draw a saved snapshot |
| `--network <name>` | the network name for saved maps (default `default`) |
| `--root <device>` | where the tree starts: name, target, address or MAC |
| `--hosts` | list end hosts one by one in the text and mermaid views |
| `--ascii` | ASCII only (the default when output is not a terminal) |
| `-o` | `text` (tree, default), `table` (links), `json`, `yaml`, `dot`, `mermaid`, `csv` |

Subcommands:

| Command | Does |
|---------|------|
| `nav map links` | one row per link: device, port, peer, peer port, confidence |
| `nav map check` | the topology checks; `--new-devices` also warns about devices the previous map did not have |
| `nav map diff [<from> [<to>]]` | what changed between two saved maps (`latest`, `previous` or files; default the latest against the one before); exit code 2 when it changed |

## nav baseline

Alias: `nav baselines`. See [Baselines and drift](../guides/baselines-and-drift.md).

| Command | Does |
|---------|------|
| `nav baseline save <name>` | collect, check and save as a baseline, with the latest saved maps |
| `nav baseline list` | the site's baselines |
| `nav baseline show <name>` | a summary; `-o json` or `-o yaml` for everything |
| `nav baseline delete <name>` | delete one |

`nav baseline save` options: the selection options, `--note <text>`,
`--only config,facts,checks,map`, and `--replace` to overwrite.

## nav diff

```sh
nav diff <from> [<to>]
```

Each side is a baseline name, `live` (read the devices now; the default
`<to>`), `latest` (the latest saved runs and maps) or a file.

| Option | Does |
|--------|------|
| `--only config,facts,checks,map` | compare only these sections |
| `--ignore <pattern>` | leave out fact keys matching this (repeatable) |
| `--all` | keep facts that change on their own (uptime, counters, usage, MAC and ARP tables) |
| `--messages` | also report check messages that changed while the status did not |
| `--baseline <name>` | same as the first argument |
| selection options | compare only these targets (and read them for `live`) |

Exit code 2 when anything changed.

## nav runs

| Command | Does |
|---------|------|
| `nav runs list` | saved collect and check runs, oldest first (`--op collect` or `--op check`) |

## nav container

| Command | Does |
|---------|------|
| `nav container images` | each image a container runs, with its digests; `--refs` prints one reference per line for a scanner |

## nav collector

| Command | Does |
|---------|------|
| `nav collector list` | the `nav-collector` builds inside this nav, with their hashes |
| `nav collector verify` | check them against their manifest |

## nav modules

| Command | Does |
|---------|------|
| `nav modules list` | the modules, the kinds and platforms they handle, and what they can do |

## nav version

Prints the version, commit and build date.

## nav completion

```sh
nav completion bash|zsh|fish|powershell
```

Prints a shell completion script. `nav completion <shell> --help` says
where to put it.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | done, nothing failed |
| `1` | nav could not do what was asked (bad inventory, missing file, bad option) |
| `2` | a check failed, a device could not be read, or `nav diff` / `nav map diff` found changes |

## Environment variables

| Variable | Same as |
|----------|---------|
| `NAVIGATOR_INVENTORY` | `-i` |
| `NAVIGATOR_PROJECT` | `--project` |
| `NAVIGATOR_SITE` | `--site` |
| `NAVIGATOR_STATE_DIR` | `--state-dir` |
| `NAV_COLLECTOR_DIR` | a directory of `nav-collector-linux-<arch>` builds, for a nav built without them |
