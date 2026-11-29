# Development

## Building

```sh
make build        # bin/nav, with the nav-collector builds for linux amd64 and arm64 inside
make help         # every target
```

`make build` builds the collector first and embeds it. A plain
`go build ./cmd/nav` has no collector; set `NAV_COLLECTOR_DIR` to a
directory of `nav-collector-linux-<arch>` builds to use one anyway.
`nav collector list` and `nav collector verify` show and check the
embedded builds.

Release builds use goreleaser (`.goreleaser.yaml`) for linux, darwin and
windows on amd64 and arm64.

## Testing

```sh
make test         # unit tests
make race         # with the race detector
make lint         # golangci-lint v2
make ci           # the gate before anything lands on develop
```

`make ci` runs the tests with the race detector, vets a Windows build,
then runs golangci-lint as Linux, macOS and Windows, because engineers
run nav on all three.

Modules are tested against recorded device output: `pkg/transport/fixture`
replays commands from a module's `testdata/`, so tests need no lab.

Work happens on `develop`.

## Adding a module

1. Create `modules/<name>/` with a type implementing `module.Module` plus
   any of `Collector`, `Checker`, `Discoverer`, `Applier` (and `Mapper` to
   feed `nav map`).
2. Call `module.Register(New())` in `init()`.
3. Blank-import it in `modules/all/all.go`.
4. Test it with `pkg/transport/fixture` and recorded output in
   `testdata/`.
5. To appear in `nav init`, implement `module.SetupProvider`: a
   `SetupSpec` with the device type, the platforms it claims from a sweep,
   its access profile match and the questions that fill the profile. The
   wizard asks them; nothing in it names a module.

New options a module reads go into `examples/inventory.yaml` (commented
out, with their defaults), the [inventory reference](reference/inventory.md),
and the [check reference](reference/checks.md) for new checks.

## Design notes

- [design.md](design.md): architecture, module model, transports, credentials, roadmap
- [network-discovery.md](network-discovery.md): sweep, crawl, map, topology checks
- [remote-collector.md](remote-collector.md): containers and the collector
- [network-storage.md](network-storage.md): NFS and SMB
- [time-sync.md](time-sync.md): time checks
