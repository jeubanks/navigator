# Navigator documentation

New to nav? Start with [Getting started](getting-started.md).

## Guides

| Guide | For when you want to... |
|-------|-------------------------|
| [Getting started](getting-started.md) | install nav and run a first check |
| [Running checks and collecting facts](guides/checks.md) | health-check devices, read the results, script it |
| [Access profiles and credentials](guides/access-and-credentials.md) | set up logins, sudo, SNMP, the keyring and SSH host keys |
| [Projects and sites](guides/projects-and-sites.md) | keep customers and sites apart |
| [Discovery and maps](guides/discovery-and-maps.md) | find what is on a network and draw how it connects |
| [Baselines and drift](guides/baselines-and-drift.md) | see what changed after a change window |
| [Containers](guides/containers.md) | check Docker, Podman and friends, and use the collector |
| [NFS and SMB file shares](guides/file-shares.md) | check mounts, exports and Samba |
| [Time sync](guides/time-sync.md) | check NTP and compare clocks |
| [The terminal UI](guides/tui.md) | browse it all in `nav tui` |
| [Troubleshooting](guides/troubleshooting.md) | fix the errors people hit first |

## Reference

- [Commands](reference/commands.md): every command and option.
- [Inventory file](reference/inventory.md): every setting in `navigator.yaml`.
- [Checks](reference/checks.md): every check, what it means, and how to fix it.

## For developers

- [Development](development.md): building, testing, adding a module.
- Design notes, written while building nav: [design.md](design.md),
  [network-discovery.md](network-discovery.md),
  [remote-collector.md](remote-collector.md),
  [network-storage.md](network-storage.md),
  [time-sync.md](time-sync.md).
