# Navigator

Navigator is a single Go binary for diagnosing and configuring Linux hosts,
network switches and clusters, with a full CLI and (soon) a TUI over the same
core library.

First targets: **Linux**, **MikroTik RouterOS** switches and **Kubernetes**
clusters. See [docs/design.md](docs/design.md) for the architecture and
roadmap.

## Status

Early scaffold. Working today: inventory with groups, labels and selectors;
the module registry and engine; local exec; SSH with agent or key file auth,
known_hosts verification and connection reuse; the Linux module (facts plus
load and memory checks) over local or SSH; table, JSON and YAML output.
MikroTik and Kubernetes are registered stubs. The TUI, apply, drift and
reports come later.

## Quick start

```sh
make build
./bin/navigator modules list
./bin/navigator check                       # no inventory: checks localhost
./bin/navigator collect -o json
./bin/navigator inventory list -i examples/inventory.yaml -l site=dc1 --kind switch
```

Global flags: `-i/--inventory` (or `NAVIGATOR_INVENTORY`, default
`./navigator.yaml`), `-o/--output table|json|yaml`, `--concurrency`,
`--timeout`, `-v`.

Targeting: `-t/--target`, `-g/--group`, `-l/--selector key=value,...`,
`--kind`, and `-m/--module` for `collect` and `check`.

Exit codes: `0` ok, `1` error, `2` a check failed or a target errored.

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
