# Navigator

Navigator (`nav`) is a command-line tool for engineers who walk into a
network and need to know what is wrong with it. Point it at Linux servers
and switches, and it logs in, reads them, and tells you what is broken,
what is about to break, and how it all connects.

It only reads. Nothing nav does changes a device.

```
$ nav check
TARGET   MODULE     CHECK                   STATUS  MESSAGE
navdev   linux      linux.memory            pass    89.6% memory available
navdev   linux      linux.dns               warn    search domain "local" is under .local, which is reserved for mDNS ...
navdev   container  container.restart-loop  fail    docker/flappy is in a restart loop (189 restarts, last exit 1)
navdev   netfs      nfs.fstab               warn    /mnt/nfs-navtest is mounted but not in /etc/fstab, so it is gone after a reboot ...
switch1  mikrotik   mikrotik.storage        warn    7.2% storage free (1.1MiB of 16.0MiB)
switch1  mikrotik   mikrotik.ntp            fail    NTP client is turned off (/system ntp client set enabled=yes servers=...)
```

It runs on macOS, Windows and Linux laptops, and talks to:

- **Linux hosts** over SSH: system health, storage, services, the network
  config (routes, DNS, bonds, VLANs, MTU, firewalls), time sync.
- **Containers** on those hosts: Docker, Podman, containerd and CRI-O.
- **NFS and SMB**, from the client and the server side.
- **MikroTik RouterOS** switches and routers, over SSH or the REST API.
- **Any vendor's switch or router** over SNMP v1, v2c or v3.

## What you can do with it

- **Health-check a site** in one command, with a plain-language finding
  for every problem. [Running checks](docs/guides/checks.md)
- **Find what is on a network** without logging in to anything, then map
  how the switches connect and where each host plugs in.
  [Discovery and maps](docs/guides/discovery-and-maps.md)
- **Catch problems that span devices**: VLANs or MTU that differ on two
  ends of a link, loops, clocks that disagree, an NFS client its server no
  longer allows. [Check reference](docs/reference/checks.md)
- **Record a baseline** before a change and see exactly what moved after
  it. [Baselines and drift](docs/guides/baselines-and-drift.md)
- **Keep customers apart**, each with its own inventory, saved data, SSH
  host keys and stored passwords.
  [Projects and sites](docs/guides/projects-and-sites.md)
- Do it all from a **terminal UI** if you prefer. [The TUI](docs/guides/tui.md)

## Quick start

You need [Go 1.24+](https://go.dev/dl/) to build it (there are no release
downloads yet).

```sh
git clone https://github.com/jeubanks/navigator.git
cd navigator
make build                 # Windows: see docs/getting-started.md
./bin/nav init             # guided setup: networks, logins, a first sweep and check
./bin/nav check            # health-check everything
./bin/nav map              # how it connects
./bin/nav tui              # or browse it all in the terminal UI
```

[Getting started](docs/getting-started.md) walks through it properly.

## Documentation

**Start here**

- [Getting started](docs/getting-started.md): install, set up a site, first checks.
- [Troubleshooting](docs/guides/troubleshooting.md): the errors people hit first.

**How to**

- [Running checks and collecting facts](docs/guides/checks.md)
- [Access profiles and credentials](docs/guides/access-and-credentials.md): logins, sudo, SNMP, the keyring, host keys
- [Projects and sites](docs/guides/projects-and-sites.md)
- [Discovery and maps](docs/guides/discovery-and-maps.md)
- [Baselines and drift](docs/guides/baselines-and-drift.md)
- [Containers](docs/guides/containers.md)
- [NFS and SMB file shares](docs/guides/file-shares.md)
- [Time sync](docs/guides/time-sync.md)
- [The terminal UI](docs/guides/tui.md)

**Reference**

- [Commands](docs/reference/commands.md)
- [Inventory file](docs/reference/inventory.md)
- [Every check, and how to fix it](docs/reference/checks.md)

**For developers**

- [Building, testing and adding a module](docs/development.md)
- Design notes: [architecture](docs/design.md),
  [network discovery](docs/network-discovery.md),
  [containers and the collector](docs/remote-collector.md),
  [network storage](docs/network-storage.md),
  [time sync](docs/time-sync.md)

## Status

Everything above works today. Kubernetes support is planned; its module
is a stub for now. nav does not change devices yet; a plan and apply
workflow comes later.

## License

MIT. See [LICENSE](LICENSE).
