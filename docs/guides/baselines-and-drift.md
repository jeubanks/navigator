# Baselines and drift

A *baseline* is a snapshot of how a site looked at one moment: each
device's inventory settings, its collected facts, its check results, and
the site's saved maps. Take one before a change, take another after, and
`nav diff` tells you what moved.

`nav init` already saves one for you, called `day0`.

## Taking a baseline

```sh
nav baseline save before-upgrade --note "pre RouterOS 7.16"
```

This collects facts and runs checks on the selected targets (read-only),
and stores them with the latest saved map of every network. It does not
read the map again; run `nav discover` or `nav map --save` first if the
map is old.

Useful options:

- `-t`, `-g`, `-l`, `--kind`, `-m`: baseline only some devices or modules.
- `--only config,facts,checks,map`: capture only some parts.
- `--replace`: overwrite a baseline of the same name.

```sh
nav baseline list
nav baseline show before-upgrade            # a summary
nav baseline show before-upgrade -o yaml    # everything
nav baseline delete before-upgrade
```

Baselines belong to the current project site, so each customer's
baselines stay with that customer.

## Comparing

```sh
nav diff before-upgrade                   # the baseline against the devices right now
nav diff before-upgrade after-upgrade     # two baselines
nav diff before-upgrade latest            # against the latest saved runs (nav check --save)
nav diff latest live -g core              # latest saved runs against now, core only
```

Each side of a diff is one of:

| Word | Means |
|------|-------|
| a baseline name | a baseline you saved |
| `live` | read the devices now (the default for the second side) |
| `latest` | the latest saved `nav collect --save` and `nav check --save` runs, the latest maps, and the inventory as it is now |
| a file path | a saved baseline, run or map file |

Output looks like this (here a group and a threshold were added to
`navdev` in the inventory, and the switch learned a new MAC address):

```
SECTION  TARGET   ITEM                                         CHANGE  BEFORE  AFTER
config   navdev   groups[web]                                  added   -       present
config   navdev   vars.mem_warn_pct                            added   -       95
facts    switch1  mikrotik:bridge_hosts[ether12#62].interface  added   -       ether12
facts    switch1  mikrotik:bridge_hosts[ether12#62].mac        added   -       7c:38:66:01:44:d4
```

The sections are:

- **config**: the target's settings in the inventory (address, groups,
  vars, its access profile).
- **facts**: what `nav collect` reads, such as versions, interfaces,
  routes, packages.
- **checks**: a check whose status changed. `--messages` also shows
  checks whose message changed while the status stayed the same.
- **map**: devices and links added, removed or changed.

`--only checks,map` compares only some sections. Only what both sides
captured is compared.

### Noise

Some facts change on their own: uptime, counters, usage. nav leaves those
out and tells you how many it skipped. `--all` keeps them.

Switches are busy, though. Their MAC tables, ARP tables and the links
nav infers from them change every few minutes as laptops and phones come
and go, so a diff of a live switch's facts can run to hundreds of lines.
When you care about configuration rather than who is plugged in, leave
those out:

```sh
nav diff before-upgrade --ignore bridge_hosts --ignore arp --ignore links
nav diff before-upgrade --only config,checks      # or skip facts entirely
```

To leave out more, add patterns. For one run:

```sh
nav diff before-upgrade --ignore 'routes*'
```

or for good, in the inventory:

```yaml
drift:
  ignore:
    - "routes"            # without a dot: any segment, so every routes.* key
    - "system.kernel"     # with a dot: this exact key
```

## In CI or a cron job

`nav diff` exits with code 2 when anything changed, 0 when nothing did.

```sh
nav diff golden --only checks,config -o json > drift.json || alert "site drifted from golden"
```

## Saved runs

`nav check --save` and `nav collect --save` keep each run.
`nav runs list` shows them, oldest first (`--op check` or `--op collect`
to filter). The `latest` side of a diff uses the newest of each, and some
checks compare with the last saved run to spot trends (NFS latency
creeping up, a container restarting faster).

## In the TUI

The Drift view (`5`) lists the site's baselines. `enter` compares the
selected baseline with the saved runs, `d` with the devices right now
(read-only), and `u` reloads the list.
