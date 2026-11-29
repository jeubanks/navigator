# Container analysis and the remote collector

Status: phases C1 (containers without push), C2 (the collector), C3
(packaging), C4 (the map and network depth) and C5 (extensions) are
built; see [What C1 built](#what-c1-built),
[What C2 built](#what-c2-built), [What C3 built](#what-c3-built),
[What C4 built](#what-c4-built) and [What C5 built](#what-c5-built).
Kubernetes nodes wait for the Kubernetes phase.

Navigator stays agentless. SSH plus the commands a stock Linux host ships
remains the default way to read a host, and nothing is ever installed on a
target. This document adds three ways to see deeper, mostly so that nav can
analyse containers properly:

1. **Runtime APIs over the SSH connection.** Docker, Podman and (through
   CRI) containerd and CRI-O answer structured JSON on a unix socket. nav
   forwards that socket over the SSH connection it already has and reads
   it with GET requests only.
2. **A push-and-run collector.** nav copies a small static Linux binary to
   the target over SSH, runs it once, reads one JSON document back, and the
   binary deletes itself. It can read things no API or stock command gives
   cleanly, such as the interfaces, routes and MTUs inside every
   container's network namespace.
3. **Kubernetes through its API**, when the deferred Kubernetes phase
   starts. The collector then also works on cluster nodes.

The hard part of option 2 is that nav runs on Mac and Windows laptops
(darwin/arm64, windows/amd64...) while targets are Linux on amd64, arm64 or
32-bit ARM. nav therefore has to carry or fetch a collector build for the
target's platform, prove it is the one we built, and run it without
leaving anything behind. Most of this document is about that.

## Contents

- [Goals and non-goals](#goals-and-non-goals)
- [Choosing a path](#choosing-a-path)
- [Runtime APIs over SSH](#runtime-apis-over-ssh)
- [The collector](#the-collector)
  - [Detecting the target platform](#detecting-the-target-platform)
  - [Builds and size](#builds-and-size)
  - [Shipping builds: embed, cache, download](#shipping-builds-embed-cache-download)
  - [Versions and protocol](#versions-and-protocol)
  - [Integrity](#integrity)
  - [Running it on the target](#running-it-on-the-target)
  - [sudo](#sudo)
  - [Safety limits](#safety-limits)
  - [Cleanup](#cleanup)
- [Policy and configuration](#policy-and-configuration)
- [Fitting the module model](#fitting-the-module-model)
- [Container data model](#container-data-model)
- [Container checks](#container-checks)
- [Kubernetes](#kubernetes)
- [Testing](#testing)
- [Security review notes](#security-review-notes)
- [Rejected options](#rejected-options)
- [Phased implementation plan](#phased-implementation-plan)

NFS and SMB diagnostics, which use the collector for mount namespaces and
safe probes, have their own design: [network-storage.md](network-storage.md).
- [Open questions for John](#open-questions-for-john)

## Goals and non-goals

Goals:

- Inventory every container on a Linux host (Docker, Podman rootful and
  rootless, containerd, CRI-O): state, health, restarts, OOM kills, image
  and its age, limits, mounts, published ports, networks.
- See container networking from inside: each network namespace's
  interfaces, addresses, MTUs, routes and DNS, joined with the host's
  bridges and, through the saved map, the switch port the host uplinks to.
- Work from macOS, Windows and Linux controllers alike.
- Work at air-gapped sites with no internet on the controller or targets.
- Be safe to run against production hosts: read-only, bounded in CPU,
  memory and time, and nothing left behind on success or failure.
- Let a project forbid the collector outright, because some customers will.

Non-goals:

- A resident agent or daemon. The collector lives for one run.
- Any write to a container, runtime or host. No `exec`, no `attach`, no
  restarts. Configuration changes stay in the future plan/apply phase.
- Running the collector inside containers or pods. It reads them from the
  host side.
- Vulnerability scanning on the target. nav exposes image digests so an
  external scanner can be plugged in (see `container.image-cves`).

## Choosing a path

For each piece of data a module needs, nav tries the cheapest path that
the target and the policy allow, and records why it fell back, the same
way the Linux module records `unavailable` sections today.

```
runtime socket over SSH  ->  collector (if allowed)  ->  plain SSH commands  ->  unavailable
```

Not everything needs the collector. Plain SSH with `sudo`, `nsenter` and
the runtime CLIs can read a lot, and that path must keep working when the
collector is off:

| Data | Socket | Collector | Plain SSH fallback |
|------|--------|-----------|--------------------|
| Containers, state, health, restart count, `OOMKilled` | yes | yes (through the socket, locally) | `docker`/`podman inspect`, `crictl inspect -o json` |
| Networks, published ports, mounts, limits | yes | yes | same CLIs |
| Image creation time, digest, size | yes | yes | `docker image inspect` |
| Disk use per image/volume/container (`system df`) | yes | yes | `docker system df -v --format json` |
| Interfaces, MTU, addresses, routes in each container netns | no | yes, `setns` | `sudo nsenter -t <pid> -n ip -j addr` per container, if `nsenter` exists |
| cgroup `memory.events` (OOM kill counts), PSI pressure, pids | no | yes | `cat /sys/fs/cgroup/...` per container |
| Container `resolv.conf`, `/etc/hosts` | no | yes, via `/proc/<pid>/root` | `sudo cat /proc/<pid>/root/etc/resolv.conf` |
| Hosts with no runtime CLI, minimal images, BusyBox | partial | yes | little |

The collector's value is therefore less "data nothing else can get" and
more: one round trip for hundreds of containers instead of several commands
each, no dependency on which tools a distro ships (`nsenter`, `jq`, `curl`,
`ip -j` on old iproute2), and one parser instead of a parser per tool
version. On a host with 300 containers the per-container `nsenter` path is
about 900 SSH sessions; the collector is one.

## Runtime APIs over SSH

`golang.org/x/crypto/ssh` implements `direct-streamlocal@openssh.com`, so
`client.DialContext(ctx, "unix", "/var/run/docker.sock")` returns a
`net.Conn` to the remote socket over the existing pooled connection. nav
runs an `http.Client` over that connection. Nothing runs on the target and
no port is opened.

Sockets nav looks for, in order (`containers.sockets` overrides):

| Runtime | Socket |
|---------|--------|
| Docker | `/var/run/docker.sock`, `/run/docker.sock`, `$DOCKER_HOST` if `unix://` |
| Podman rootful | `/run/podman/podman.sock` (Docker-compatible API plus libpod API) |
| Podman rootless | `/run/user/<uid>/podman/podman.sock`, for the login user |
| containerd, CRI-O | CRI gRPC on `/run/containerd/containerd.sock`, `/var/run/crio/crio.sock` |

Rules and limits:

- **GET only, allow-listed paths.** The API client has a fixed list of
  read endpoints (`/version`, `/info`, `/containers/json`,
  `/containers/{id}/json`, `/networks`, `/networks/{id}`, `/images/json`,
  `/images/{id}/json`, `/volumes`, `/system/df`, and their libpod
  equivalents). Any other method or path is refused in code before a byte
  is sent. It never calls `exec`, `attach`, `archive`, `export`, `logs` or
  any POST/DELETE. Even `stats` is left out at first (it streams).
- **Permissions.** The forwarded socket is opened as the SSH login user.
  Docker's socket is `root:docker 0660`, so this works only for users in
  the `docker` group (which is already root-equivalent; see the security
  notes). On permission denied with `become_credentials` set, nav falls
  back to the collector as root or `sudo docker inspect`. SSH forwarding
  cannot itself run as root.
- **sshd settings.** `AllowStreamLocalForwarding` defaults to yes, but
  hardened hosts often set it (or `DisableForwarding`) to no. The channel
  open then fails with "administratively prohibited", and nav falls back
  without retrying.
- **Never start anything.** A rootless Podman socket exists only while
  `podman.socket` is active. nav does not start it; it uses the `podman`
  CLI instead.
- **CRI.** containerd and CRI-O speak gRPC. A gRPC client would add several
  MB to nav, so phase C1 reads them with `crictl ... -o json` over SSH, and
  the collector speaks a minimal CRI client later (C5) if crictl is too
  often missing. Docker's own containerd namespace (`moby`) is covered by
  the Docker API.
- **Size caps.** Every response is read through a limit (default 64 MiB)
  and decoded strictly.

## The collector

`nav-collector` is a separate main package, `cmd/nav-collector`, built for
Linux only with `CGO_ENABLED=0`, so it is one static file with no libc
dependency and runs on glibc, musl and BusyBox systems alike. Its logic
lives in a library (`pkg/collector/agent`) that nav also links, so when
nav itself runs on a Linux host with the `local` transport it runs the
same code in-process instead of pushing anything.

What it does, and nothing else:

- reads `/proc`, `/sys` and cgroup files;
- makes netlink dumps (links, addresses, routes, neighbours) with the
  standard library's `syscall.NetlinkRIB`;
- enters network namespaces with `setns(CLONE_NEWNET)` on a locked OS
  thread to repeat those dumps per container (needs root);
- talks to local runtime sockets with GET requests, same allow-list as
  above;
- writes one JSON document to stdout and logs to stderr.

It opens no TCP or UDP sockets, executes no other programs, and writes
nowhere but its own temporary directory, which it removes. Those three
rules are part of the review checklist for every collector change, and a
test greps the package for `exec.Command`, `net.Dial("tcp"` and file
writes outside the temp directory.

### Detecting the target platform

nav already runs `uname` as part of Linux collection. Before a push it
runs one probe, cached per target for the run:

```sh
uname -sm; getconf LONG_BIT 2>/dev/null; cat /proc/sys/kernel/osrelease
```

| `uname -m` | Build | Notes |
|------------|-------|-------|
| `x86_64` | linux/amd64 | GOAMD64=v1, so it runs on any x86-64 CPU |
| `aarch64`, `arm64` | linux/arm64 | Also used on Raspberry Pi OS 32-bit userland on a 64-bit kernel: a static binary needs only the kernel |
| `armv7l`, `armv6l`, `armv8l`, `i686`, `riscv64`, `ppc64le`, `s390x` | none | Not built (out of scope): plain SSH only, with the reason |
| `aarch64_be`, `armv8b` | none | Big-endian ARM: the arm64 build is little-endian only, so plain SSH with that reason |
| anything else, or not Linux | none | Fall back to plain SSH and say why |

The kernel must be 3.2 or newer for current Go. Older kernels (RHEL 6)
fall back to plain SSH. Page size (4K, 16K, 64K on some arm64 and ppc64le)
needs nothing special from Go.

### Builds and size

A spike (in the session scratchpad, not committed) built a stdlib-only
program with the same ingredients as the collector: netlink dump, `setns`,
JSON encoding and a unix-socket client. Stripped (`-trimpath -ldflags="-s
-w"`), Go 1.27:

With `net/http` for the socket client:

| Build | Raw | gzip -9 | xz -9e | zstd -19 |
|-------|-----|---------|--------|----------|
| amd64 | 6.66 MB | 2.80 MB | 2.22 MB | 2.41 MB |
| arm64 | 6.16 MB | 2.52 MB | 1.89 MB | 2.14 MB |
| arm (v6) | 6.62 MB | 2.73 MB | 2.00 MB | 2.27 MB |
| 386 | 6.50 MB | 2.76 MB | 2.16 MB | 2.36 MB |
| riscv64 | 5.90 MB | 2.64 MB | 2.08 MB | 2.29 MB |
| ppc64le | 6.55 MB | 2.56 MB | 1.90 MB | 2.15 MB |
| s390x | 6.82 MB | 2.71 MB | 2.03 MB | 2.27 MB |

Without `net/http` (a hand-written HTTP/1.0 GET, which is all the
allow-list needs):

| Build | Raw | gzip -9 | xz -9e | zstd -19 |
|-------|-----|---------|--------|----------|
| amd64 | 3.15 MB | 1.35 MB | 1.10 MB | 1.18 MB |
| arm64 | 3.01 MB | 1.22 MB | 0.93 MB | 1.05 MB |
| arm (v6) | 3.08 MB | 1.27 MB | 0.95 MB | 1.08 MB |

For comparison, `nav` itself is 14.8 MB stripped (darwin/arm64).

Decisions from this:

- **No `net/http` in the collector.** It halves the binary. The collector
  needs only GET with `Connection: close` and a bounded body; chunked
  responses are avoided by sending HTTP/1.0. nav keeps using `net/http`
  for the forwarded socket, since it is linked into nav anyway.
- **gzip, not xz or zstd.** gzip is in the standard library (no new
  dependency in nav), decompresses in milliseconds, and `gzip -dc` exists
  on nearly every target, including BusyBox, so nav can send the
  compressed bytes and save bandwidth. xz would save another 20% but adds a
  dependency and is often missing on minimal targets.
- Expect the real collector to grow to about 4 MB raw and 1.6 to 1.8 MB
  gzipped per build as tasks are added. Phase C2 adds a CI check that
  fails if a build passes 2.5 MB gzipped.

### Shipping builds: embed, cache, download

| Option | nav size | Works air-gapped | Covers | Cost |
|--------|----------|------------------|--------|------|
| A. Embed every build | +11 to 13 MB | yes | everything | nav nearly doubles; most users never see s390x |
| B. Embed amd64, arm64, arm (v6) | +about 5 MB | yes | nearly every real target | rare platforms need a pack |
| C. Download from GitHub releases on demand | +0 | no | everything | controller needs internet; first run slower; must verify signatures |
| D. Local cache directory, filled by import or download | +0 | yes, with import | whatever was imported | an extra step for users |

**Recommendation: B plus D, with C as an explicit command.**

- Release builds of nav embed gzipped amd64 and arm64 collectors (the
  only supported platforms in the end, see [What C3 built](#what-c3-built)) with `//go:embed`, behind a build tag `embedcollector` so a
  plain `go build ./cmd/nav` or `go install` still compiles (it just has no
  embedded collectors and says so when a push is needed). `make build`
  builds the collectors first and sets the tag, so dev builds have them.
- Each release also publishes `nav-collectors_<version>.tar.gz`, a
  **collector pack** with the amd64, arm64 and ppc64le builds, a manifest
  and its signature.
- The cache lives at `os.UserCacheDir()/navigator/collectors/<version>/`
  (`~/Library/Caches` on macOS, `%LocalAppData%` on Windows,
  `$XDG_CACHE_HOME` on Linux), so it is right on every controller OS.
  `nav collector import <pack>` verifies and unpacks a pack there; this is
  the air-gapped path (copy the pack on a USB stick with nav itself).
- `nav collector fetch [--arch ...]` downloads the pack for nav's own
  version from the GitHub release into the cache. nav never downloads on
  its own in the middle of a run unless `collector.download: true`, because
  an unexpected outbound connection from a consultant's laptop on a
  customer network is a surprise nobody wants.
- `nav collector list` shows which builds are embedded and cached, with
  their hashes; `nav collector verify` re-checks the cache.

Lookup order for a target's build: `--collector-dir` (dev override, warns),
embedded, cache, download (only if allowed), else fall back to plain SSH.

### Versions and protocol

- **Exact build pinning.** A nav release only ever runs the collector built
  from the same commit. Embedded builds are by construction; cached and
  downloaded ones must match nav's version and the hashes in a manifest
  signed for that version. Since the collector is pushed fresh every run
  there is never an old collector lying on a target to be compatible with.
- **Protocol version anyway.** Request and response carry
  `"proto": "nav.collector/v1"`. A major bump is a breaking change; minor
  additions are new task kinds and new optional fields, which the
  collector lists in `capabilities`. This keeps `--collector-dir` dev
  builds, fixtures and the in-process path honest, and gives a clear error
  instead of garbage if anything is mismatched.
- **Request** (stdin):

```json
{
  "proto": "nav.collector/v1",
  "nav_version": "0.9.0",
  "deadline": "2026-11-28T21:05:00Z",
  "timeout_ms": 57000,
  "sandbox": "warn",
  "limits": {"max_rss_mb": 256, "max_output_mb": 32, "procs": 1, "workers": 4},
  "redact_env": true,
  "tasks": [
    {"id": "rt", "kind": "runtime.inventory", "args": {"runtimes": ["docker", "podman"]}},
    {"id": "ns", "kind": "netns.scan", "args": {"pids": "containers"}},
    {"id": "cg", "kind": "cgroup.stats", "args": {"scope": "containers"}}
  ]
}
```

- **Response** (stdout, one document):

```json
{
  "proto": "nav.collector/v1",
  "collector": {"version": "0.9.0", "commit": "24a1075", "goarch": "amd64"},
  "capabilities": ["runtime.inventory", "netns.scan", "cgroup.stats"],
  "euid": 0,
  "results": [
    {"id": "rt", "ok": true, "duration_ms": 41, "data": {}},
    {"id": "ns", "ok": false, "error": "setns: operation not permitted (needs root)"}
  ],
  "truncated": false
}
```

  Task failures are per task, like Linux sections today. Exit code 0 means
  the document is complete; 2 means it was cut short by a limit
  (`truncated: true`); anything else means nav treats the whole run as
  failed and falls back.

### Integrity

What nav sends must be exactly what we built, and what runs must be what
nav sent.

- **Embedded builds** are trusted because they are inside the nav binary,
  whose own integrity comes from the release `checksums.txt`. nav also
  embeds a manifest of their SHA-256 hashes and checks the decompressed
  bytes against it before every push (cheap; catches a bad build step).
- **Packs** carry `manifest.json` (version, and per build the file name,
  SHA-256 and size) and `manifest.json.sig`, an **Ed25519** signature. The
  release public key is compiled into nav; verification uses
  `crypto/ed25519` from the standard library and needs no network, so it
  works air-gapped. nav verifies the signature, then each file's hash, on
  import, on fetch, and again from the cache before each push.
  Sigstore/cosign keyless signing was considered but needs online
  transparency-log lookups to verify, which fails at air-gapped sites.
  goreleaser's `signs:` step runs the signer in CI with the private key
  from a repository secret.
- **On the target**, the SSH channel's MAC already protects the bytes in
  transit. The upload script checks the byte count, and `sha256sum` when
  present, against the value nav passes, which catches a full disk or a
  truncated write. On the root path (below), root re-checks the hash after
  copying the file into a root-owned directory and before exec, which
  closes the window where another process could swap the file.
- **Reproducibility.** Collector builds use `-trimpath`, fixed ldflags and
  `mod_timestamp`, so anyone can rebuild a release and compare hashes, and
  customers can allow-list the published hashes in fapolicyd or their EDR.

### Running it on the target

One SSH session does the whole thing as the login user. nav streams the
gzipped binary on stdin, followed by the request; the script reads exactly
N bytes of binary so the rest of stdin is the request.

```sh
set -eu
umask 077
for d in "$NAV_DIR" "${XDG_RUNTIME_DIR:-}" /dev/shm "${TMPDIR:-/tmp}" /var/tmp "$HOME/.cache"; do
  [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] || continue
  # remove our own leftover directories older than an hour, then try this one
  find "$d" -mindepth 1 -maxdepth 1 -type d -name 'nav-collector.??????' -user "$(id -u)" -mmin +60 -exec rm -rf {} + 2>/dev/null || true
  w=$(mktemp -d "$d/nav-collector.XXXXXX") || continue
  printf '#!/bin/sh\nexit 0\n' > "$w/t" && chmod 700 "$w/t"
  if "$w/t" 2>/dev/null; then rm -f "$w/t"; break; fi
  rm -rf "$w"; w=
done
[ -n "${w:-}" ] || { echo 'nav: no writable exec-capable directory' >&2; exit 97; }
trap 'rm -rf "$w"' EXIT HUP INT TERM
head -c "$NAV_GZ_SIZE" | gzip -dc > "$w/c"
[ "$(wc -c < "$w/c")" -eq "$NAV_SIZE" ] || exit 98
command -v sha256sum >/dev/null && { echo "$NAV_SHA  $w/c" | sha256sum -c --status || exit 98; }
chmod 700 "$w/c"
nice -n 19 "$w/c" --run -    # reads the request from the rest of stdin
```

(Sketch: the real script also handles a missing `gzip` by sending the raw
bytes, and wraps the run in `timeout -s KILL` and `ionice -c3` when those
exist.)

Notes:

- **Directory choice.** `$XDG_RUNTIME_DIR` (`/run/user/<uid>`, tmpfs, made
  by systemd-logind) comes first: it is RAM-backed, private to the user and
  wiped at logout, which is as close to memory-only as a shell allows.
  `/dev/shm` is also tmpfs. `noexec` mounts, which hardened hosts set on
  `/tmp`, `/dev/shm` and `/var/tmp`, are detected by actually executing a
  two-line script rather than parsing mount options, which also catches
  fapolicyd and SELinux denials. `collector.dir` names one directory
  instead of the list.
- **True memory-only exec** (`memfd_create` plus `execveat`) needs code on
  the target to make the call, which a POSIX shell cannot do. Python or
  Perl one-liners could, but relying on them is fragile, looks exactly
  like malware to EDR, and is rejected. A tmpfs directory that is deleted
  immediately gets the same result in practice.
- **Self-deletion.** The collector unlinks its own file and directory as
  its first act (Linux keeps a running file's inode), so nothing is
  visible on disk even if the SSH session is killed a millisecond later.
  The `trap` and the hourly sweep cover the small window before exec.
  The sweep removes only directories named exactly as mktemp makes them
  (`nav-collector.` and six characters), never a file such as
  `nav-collector.yaml`.
- **fapolicyd / application allow-listing.** RHEL-family hosts with
  fapolicyd refuse to run untrusted files. The test exec fails, nav reports
  "exec denied by policy" and falls back. Customers who want the collector
  there can trust its published hash.
- **Bandwidth.** About 1.3 MB per target per run, gzipped. Fine on a LAN;
  across a slow WAN link, `collector.push: false` for that site or profile.

### sudo

Most collector tasks need root: `setns` needs `CAP_SYS_ADMIN`, Docker's
socket needs root or the `docker` group, and other users' cgroups and
`/proc/<pid>/root` need root.

`collector.run_as` is `user` (default) or `root`. With `root` and
`become_credentials` set:

1. The binary and request are uploaded into the user's private directory
   as above, without sudo.
2. One `RunPrivileged` call (the existing sudo path, which puts the
   password on stdin and then redirects the command's stdin from
   `/dev/null`) runs a second short script as root: make a root-owned
   `0700` directory with `mktemp -d` under `/run`, `install -m 0500 -o 0
   -g 0` the binary and request into it, verify the SHA-256 as root
   (refuse to run if `sha256sum` is missing, since root must not run a
   file it cannot check), exec it with the request file, and remove both
   directories on exit.

So the password never shares stdin with the binary, and root never
executes a file that a non-root process can still modify. `sudo -n` with
NOPASSWD rules works the same. `run_as: root` without any way to become
root is a configuration error reported before connecting.

When the collector runs as the user, tasks that need root report
`needs root` and the module falls back for that data only.

### Safety limits

Production hosts first. Defaults, all overridable by `collector:` settings:

| Limit | Default | How |
|-------|---------|-----|
| Wall time | 60s (at most 10m), and always less than the target's timeout | `timeout_ms` in the request, counted on the target's own clock so clock skew does not matter (`deadline`, nav's clock, is only for older collectors); the collector exits at it; `timeout -s KILL` wrapper when present; nav's context end kills the SSH session |
| CPU | 1 OS thread for Go code, nice 19, idle IO class | `GOMAXPROCS`, `nice`, `ionice -c3` |
| Memory | soft 64 MiB, hard 256 MiB | `GOMEMLIMIT`; a watchdog reads `/proc/self/statm` and exits with partial output past the hard limit |
| Output | 32 MiB | the collector stops adding results and sets `truncated` |
| Concurrency | 4 namespace workers | bounded pool inside the collector |
| Lifetime | ends with the session | `PR_SET_PDEATHSIG` and stdin EOF both end it |

Optionally, as root with systemd, `collector.cgroup: true` runs it inside
`systemd-run --scope -p MemoryMax=256M -p CPUQuota=25%`, which makes the
kernel enforce the limits. It is off by default because it creates a
transient unit that shows up in the journal.

The collector never runs more than once per target at a time; the engine
already runs one module invocation per target, and the collector session
is shared by every module that asks for it in that run.

### Cleanup

| Failure | What removes the files |
|---------|------------------------|
| Normal end | the collector removed them at start; `trap` removes the directory |
| Collector crashes or is killed | already unlinked at start |
| SSH drops after upload, before exec | `trap` on HUP; if the shell is killed outright, the next run's hourly sweep; tmpfs is wiped at reboot or logout |
| Disk full during upload | size or hash check fails, `trap` removes the directory |
| Root path | the root script's own `trap` removes the root copy, then the user directory |

Nothing is ever installed: no unit files, no cron, no files outside the
temporary directory, no `known_hosts` or SSH keys changed on the target.

## Policy and configuration

Three layers, the strictest wins for push permission:

1. **Project** (`project.yaml`), for what a customer allows. A `deny`
   here cannot be overridden by any inventory, profile or flag.

```yaml
policy:
  collector_push: deny        # allow | deny (default allow: the inventory decides)
  collector_download: deny    # allow | deny: never fetch packs for this project
```

2. **Inventory and access profiles.** The collector is set once per
   device type, like other access settings, under `collector:` in
   `defaults`, an access profile, or a target:

```yaml
defaults:
  collector:
    push: false            # copy and run nav-collector on targets (default false)
    # run_as: user         # user | root (root needs become_credentials or NOPASSWD sudo)
    # dir: ""              # one directory to use on the target instead of the search list
    # timeout: 60s         # wall time on the target, capped below the target timeout
    # max_memory: 256MiB   # hard limit; soft limit is a quarter of it
    # cpus: 1              # GOMAXPROCS
    # workers: 4           # namespaces read at once
    # nice: 19
    # cgroup: false        # systemd-run --scope with MemoryMax/CPUQuota (root only)
    # download: false      # fetch missing builds from GitHub releases during a run
    # redact_env: true     # keep container env var names, drop their values

  # Container settings are target vars (see "What C1 built"), so an
  # access profile sets them for every host of a type.

access:
  linux-servers:
    match: {kind: host, platform: linux}
    collector:
      push: true
      run_as: root
```

3. **Run flags.** `--collector=off|auto|force` (`off` never pushes,
   `force` fails instead of falling back, for testing) and
   `--collector-dir` for dev builds.

`nav collect -o json` reports per target which path each section used
(`via: socket | collector | ssh`) and why it fell back, so a run against a
customer site shows exactly what was executed where. These options go into
`examples/inventory.yaml` and John's `navigator.yaml` (commented out) in
the phase that adds them.

## Fitting the module model

New pieces, all compiled in like every other module:

```
cmd/nav-collector/       main for the collector (linux only)
pkg/collector/           protocol types, Session (push, run, decode), policy, build lookup
pkg/collector/agent/     the task implementations, shared by the binary and in-process use
pkg/collector/builds/    embedded gzipped builds + manifest (build tag embedcollector)
pkg/container/           vendor-neutral container model, runtime API client (GET allow-list)
modules/container/       module "container": Collect, Check, later Map
```

- `module.Env` gets a lazily created `Collector(ctx)` beside `Transport`,
  so a module asks for collector results and never deals with pushing,
  platforms or policy. It returns `collector.ErrNotAllowed`,
  `ErrUnsupportedPlatform` and similar typed errors that modules turn into
  fallbacks. All modules on a target share one collector session per run,
  so tasks from several modules go in one request where possible.
- `transport.SSH` gets `DialUnix(ctx, target, path) (net.Conn, error)` on
  the pooled connection, and a `Stream` capability (`Run` with an
  `io.Reader` stdin) for the upload. The `local` transport implements both
  trivially; the `fixture` transport replays them.
- `modules/container` is a normal module: kind `host`, platform `linux`,
  transports `ssh` and `local`. It is registered in `modules/all`, and the
  existing Linux module is untouched. The Linux module may later ask the
  collector for sections it currently reads with many commands, but that is
  not part of this work.
- Container facts are under the `container` module key
  (`container:containers.<name>.state`), so `nav diff` and baselines track
  them like any other facts, with restart counts and usage marked
  volatile.

## Container data model

Shared by Docker, Podman, containerd and CRI-O, filled by whichever path
read it (sketch, `pkg/container`):

```go
type Host struct {
    Runtimes   []Runtime
    Containers []Container
    Networks   []Network
    Images     []Image
    Volumes    []Volume
    Disk       *DiskUsage // runtime data root: filesystem, size, free, inodes
}

type Runtime struct {
    Name, Version, APIVersion string // docker 27.3.1, podman 5.2...
    Rootless   bool
    Socket     string
    DataRoot   string // /var/lib/docker
    CgroupVer  int    // 1 or 2
    LogDriver  string
}

type Container struct {
    ID, Name, Runtime, Image, ImageID string
    Pod        string            // pod or compose project, when known
    State      string            // running, exited, restarting, paused, dead
    ExitCode   int
    StartedAt, FinishedAt time.Time
    Restarts   int
    RestartPolicy string
    OOMKilled  bool
    OOMKills   int               // from cgroup memory.events, when read
    Health     *Health           // status, failing streak, last output (trimmed)
    Limits     Limits            // memory, memory+swap, CPUs, pids
    Usage      *Usage            // memory current, PSI, pids (collector)
    Privileged bool
    CapAdd     []string
    NetworkMode string           // bridge, host, none, container:<id>, <network>
    Ports      []PortBinding     // host IP, host port, container port, protocol
    Mounts     []Mount           // type, source, destination, read-only
    LogPath    string
    LogBytes   int64
    EnvKeys    []string          // values redacted by default
    Labels     map[string]string
    Netns      *Netns            // collector: interfaces, routes, resolv.conf
}

type Netns struct {
    Interfaces []topology.Interface // same struct the Linux module and map use
    Routes     []topology.Route
    DNS        []string
    Search     []string
}
```

`Netns` reuses the topology interface and route types, so the MTU and
routing checks that already exist for hosts work on containers unchanged,
and a container can later appear in the map as a device behind its host's
bridge (veth peer index gives the link).

## Container checks

All read-only; thresholds are `containers:` vars, so a profile can set them
for every host. Checks that need data a path could not read report `skip`
with the reason.

| Check | Warns / fails when | Needs |
|-------|--------------------|-------|
| `container.state` | fail: a container with restart policy `always`/`unless-stopped` is not running, or is `dead`. warn: exited non-zero within the last day | socket or CLI |
| `container.restart-loop` | fail: `restarting` now, or restarts rose by more than `restart_warn` since the last saved run. warn: restart count over `restart_warn` | socket or CLI; saved runs for the rate |
| `container.oom` | fail: `OOMKilled` on the last exit, or `memory.events` `oom_kill` rose since the last run. warn: any OOM kill since start, or memory use above 90% of its limit | cgroup data needs collector or sudo |
| `container.health` | fail: `unhealthy`. warn: health check failing streak above zero, or no health check on a container that publishes ports | socket or CLI |
| `container.exposure` | warn: a port published on `0.0.0.0`/`::` that is not in `expose_allow`; fail: it is published while the host firewall (from Linux facts: ufw/firewalld) is active, because Docker's iptables rules bypass both, so the operator likely believes it is blocked. warn: `--network host`, `--privileged`, `CAP_SYS_ADMIN`/`NET_ADMIN`, or the Docker socket mounted into a container | socket or CLI, plus Linux firewall facts |
| `container.image-age` | warn: image created over `image_max_age_days` ago; running image ID differs from what its tag now points to (pulled but not recreated); tag `latest` | socket or CLI |
| `container.image-cves` | hook only: emits image references and digests; a scanner integration (Trivy or Grype on the controller, against a registry or an exported SBOM) can attach findings later. Nothing is scanned on the target | facts |
| `container.limits` | warn: no memory limit; memory limit above host RAM; sum of CPU limits above host CPUs times `cpu_overcommit` | socket or CLI, Linux facts |
| `container.mtu` | fail: a container interface MTU above its host bridge's or the host uplink's MTU (common with VXLAN, WireGuard or cloud uplinks at 1450 while Docker's default bridge stays 1500, which breaks large TLS and PMTU silently). warn: networks with differing MTUs on one host | collector, or nsenter over SSH; Linux facts |
| `topology.container-mtu-mismatch` | the same comparison carried through the saved map to the switch port the host uplinks to, the container-side extension of `topology.host-mtu-mismatch` (compares against the switch port's L3 MTU, as fixed in 24a1075) | map plus collector |
| `container.subnets` | fail: a container network subnet overlaps a host route or a connected LAN (Docker's `172.17.0.0/16` and `172.18+` pools often collide with customer `172.16.0.0/12` networks, making those hosts unreachable from the box). warn: overlaps with subnets seen elsewhere in the site's map | socket or CLI, Linux routes, map |
| `container.dns` | fail: a container's resolver is unreachable from its namespace or is a loopback stub that is not the runtime's embedded DNS. warn: differs from the host's resolvers with no `--dns` set | collector |
| `container.forwarding` | fail: containers on bridge networks while `net.ipv4.ip_forward` is 0, or the iptables FORWARD policy drops with no Docker chains (often after a firewall reload wiped them). warn: `br_netfilter` missing where the runtime expects it. Also report a Docker daemon failing on its firewall backend (seen on Rocky 10: firewalld 2.x with no `iptables` package and Docker 29 on its iptables default; the fix is `firewall-backend: nftables`) | Linux facts, sudo for iptables |
| `container.disk` | fail/warn: runtime data root over `fs_fail_pct`/`fs_warn_pct` for space or inodes (overlay layers are inode-heavy). warn: reclaimable images and build cache over 25% of the filesystem; volumes no container uses | socket (`system df`) or CLI |
| `container.logs` | warn: `json-file` logging with no `max-size` and a log over `log_max_mb`; `/var/lib/docker/containers` growing between runs | socket or CLI, sudo for sizes |

## Kubernetes

When the deferred Kubernetes phase starts, the Kubernetes module reads
pods, containers, restarts, OOM-killed last states, probes and resource
requests through the API with client-go. The node side then reuses this
work: for a cluster node in the inventory, the container module reads CRI
(containerd or CRI-O) through crictl or the collector, and pod and
container names come from the CRI labels (`io.kubernetes.pod.name`,
`io.kubernetes.pod.namespace`), so `container.mtu` and the netns data join
API pods to node namespaces. nav never pushes anything into pods or runs a
DaemonSet; that would be an install.

## Testing

- **Collector tasks** run against recorded `/proc`, `/sys` and netlink
  data through small interfaces, like the Linux module's fixtures, plus a
  `linux`-only integration test that runs the real binary in a network
  namespace in CI (GitHub's Ubuntu runners allow `unshare -n` as root).
- **Push and run** is tested end to end with `pkg/transport/sshtest`,
  extended so a handler can read stdin: the test server runs the upload
  script logic and checks the bytes, sizes and hashes, including noexec,
  fapolicyd-style exec denial, disk full and dropped sessions.
- **Runtime API** is tested with an `httptest` server on a unix socket
  answering recorded Docker and Podman responses (recorded from navdev, see
  below), and the allow-list has a test that every non-GET or unlisted path
  is refused.
- **Platform matrix:** CI cross-builds every collector build, enforces the
  size budget, and runs the amd64 and arm64 builds natively and the others
  under `qemu-user` for a smoke test (`--version` and one task).
- **Lab:** navdev (Rocky, amd64) needs a container runtime for live tests.
  Podman is in Rocky's base repos and covers rootless and rootful; Docker
  CE would add the Docker API. switch1 is never touched.

## Security review notes

1. **The Docker socket is root.** Anyone who can talk to it can start a
   privileged container. nav's client is GET-only with a fixed path list,
   checked before sending, and covered by tests. Docs must say plainly
   that putting the SSH user in the `docker` group to let nav read it gives
   that user root; prefer `run_as: root` through sudo with a scoped rule,
   or the collector.
2. **Inspect output carries secrets.** Container env vars routinely hold
   passwords and tokens. By default nav keeps env var names and drops the
   values (`redact_env: true`), and drops label values whose keys look
   secret (`*password*`, `*token*`, `*secret*`, `*key*`). Saved runs and
   baselines are already `0600` in `0700` directories.
3. **Running our binary on customer hosts.** Push is off by default, can
   be denied per project, and every push is logged on the controller
   (target, user, directory, build hash, duration). The collector's
   behaviour is limited by design (no network, no exec, no writes outside
   its directory) and enforced in review and by tests. A later hardening
   step can apply a Landlock ruleset (Linux 5.13+) so the kernel enforces
   the write restriction, and a seccomp filter denying `connect` to
   anything but `AF_UNIX`/`AF_NETLINK`.
4. **Supply chain.** Embedded builds come from the same CI run as nav;
   packs are Ed25519-signed with a key held only in CI; verification is
   offline. Builds are reproducible so a customer can rebuild and compare.
   The collector has no third-party dependencies, only the standard
   library, which keeps its review surface small.
5. **Tampering on the target.** As the login user, files live in a `0700`
   directory owned by that user; any process able to swap them already runs
   as that user. As root, root takes only the binary from the user's
   directory: it copies it into a root-owned directory and checks its size
   and hash before exec. The request is written by the root script itself,
   never read from the user's directory. nav accepts the `dir=` the user's
   script prints only when it is an absolute path of plain names ending in
   mktemp's `nav-collector.XXXXXX`, and the root script checks that shape
   again (and that it is a real directory, not a symlink) before it removes
   anything.
6. **EDR and audit.** Executing a fresh binary from `/run/user` or `/tmp`
   is what many intrusions look like, and EDR products may alert or kill
   it. That is a strong reason for opt-in. The binary has a stable name
   and published hashes so security teams can allow-list it, and the docs
   say so.
7. **Untrusted output.** nav treats collector output as untrusted input:
   size-capped, strictly decoded, and never evaluated. The cap is on nav's
   side too: nav keeps at most twice the collector's `max_output_mb` plus
   1 MiB of the run's stdout (`transport.WithOutputLimit`) and stops the
   command past it, so a hostile target cannot fill the engineer's memory.
   Every other command over SSH or local is capped at 64 MiB of stdout
   and 64 MiB of stderr (`transport.DefaultOutputLimit`). A compromised host
   can lie to nav, as it can to any read-only tool; checks report what the
   host said.
8. **Downloads.** Only from the GitHub release of nav's own version, over
   HTTPS, only when asked, and always verified against the compiled-in key
   before the file reaches the cache.

## Rejected options

- **A resident agent or a DaemonSet:** an install, against the project's
  agentless rule, and something customers must approve and patch.
- **Copying nav itself to the target:** it is 15 MB, built for the
  controller's OS, and carries far more code than needed on a production
  host.
- **Python or shell collectors:** depend on interpreter versions present
  on the host, cannot call `setns`, and Python is absent on many minimal
  and container hosts.
- **memfd exec through Perl or Python:** fragile and indistinguishable
  from fileless malware.
- **Cosign keyless signatures:** verification needs the transparency log
  online, which fails air-gapped.
- **Embedding every build:** nearly doubles nav for platforms most users
  never meet; the pack covers them.
- **A gRPC client in nav for containerd/CRI-O in the first phases:** adds
  several MB to nav; `crictl` over SSH covers it until the collector
  speaks CRI.

## What C1 built

`modules/container` (module `container`, kind `host`, platform `linux`) and
`pkg/container`, tested against fixtures recorded from navdev (Rocky 10.3
with Docker 29.10 and Podman 6.1, rootful and rootless) and run live from
a Mac.

- **Finding runtimes.** One probe command reports the login UID, which of
  `docker` and `podman` exist, which sockets exist and whether the user may
  open them (`[ -r ] && [ -w ]`, since OpenSSH's refusal to forward says
  only "open failed"), and the state of `docker.service`, `podman.socket`,
  `firewalld` and `ufw`. Candidates are `docker`, `podman` (rootful) and
  `podman-rootless` (the login user's).
- **Reading.** Socket first over `transport.UnixDialer` (SSH
  `direct-streamlocal@openssh.com`, or a local socket when nav runs on
  Linux), with the GET-only client and its path allow-list
  (`/_ping`, `/version`, `/info`, `/containers/json`,
  `/containers/{id}/json`, `/networks`, `/images/json`). Otherwise the CLI:
  `version`, `info`, then `inspect` of every container, network and image
  in one command each. A container, network or image removed between
  the list and the inspect does not fail the read: when inspect exits
  non-zero but its stdout is valid JSON and every stderr line says "no
  such ..." (or Podman's "image not known" / "network not found"), nav
  keeps the rest. Any other error still fails. Rootful Podman, and Docker when the user is not in
  the `docker` group, go through sudo when `vars.sudo` or
  `become_credentials` allow it. Both paths fill the same model.
- **Never start anything.** If `docker.service` is not active, nav does
  not touch `docker.sock`, because connecting to a socket-activated
  `docker.socket` would start the daemon. The runtime is reported down.
- **Redaction.** Env var values are dropped and secret-looking label
  values replaced unless `container_redact_env: false`.
- **Facts** are keyed by runtime: `container:containers.docker[web].state`,
  `runtimes`, `networks`, `images`, and `unavailable` with reasons.
  `restart_count`, `started_at` and `finished_at` are volatile for
  `nav diff`.
- **Checks:** `container.runtime` (installed but down, or not readable),
  `container.state`, `container.restart-loop`, `container.oom`,
  `container.health`, `container.exposure`, `container.privileges`,
  `container.image-age` (also a container running an older image than
  its tag now names), `container.limits`, `container.subnets` (container
  networks against the host's routes and against other rootful
  runtimes), `container.forwarding` (IPv4 forwarding off for a rootful
  runtime), `container.disk` (data root fill and unused images) and
  `container.logs` (Docker `json-file` with no `max-size`, and log files
  over `container_log_max_mb`).

Vars, all optional, set on a target or an access profile:

| Var | Default | Meaning |
|-----|---------|---------|
| `container_runtimes` | all found | `docker`, `podman`, `podman-rootless` |
| `container_socket_forward` | true | false reads through the CLI only |
| `container_redact_env` | true | keep env var names only |
| `container_workers` | 4 | inspect requests at once |
| `container_ignore` | none | container name patterns to leave out |
| `container_restart_warn` | 5 | restart count that warns; 0 off |
| `container_expose_allow` | none | ports (`8080` or `8080/tcp`) expected on all addresses |
| `container_image_max_age_days` | 180 | 0 off |
| `container_require_memory_limit` | false | warn on running containers with no memory limit |
| `container_cpu_overcommit` | 2.0 | warn when CPU limits sum above this times the host's CPUs |
| `container_log_max_mb` | 1024 | 0 off |
| `fs_warn_pct`, `fs_fail_pct` | 85, 95 | shared with the Linux module |

Changes from the design above, from what navdev showed:

- `container.exposure` warns rather than fails. A port on all addresses is
  often intended; the message says when a rootful runtime's own firewall
  rules let it past an active firewalld or ufw. Rootless ports (pasta,
  slirp4netns) are ordinary listeners the host firewall does filter, so
  they get no such note.
- `container.privileges` is its own check (privileged, host network,
  risky capabilities, a runtime socket or `/` mounted read-write).
- Missing memory limits warn only with `container_require_memory_limit`.
- Rootless networks are not compared with rootful ones: they live in the
  user's own namespace (navdev's rootful and rootless Podman both use
  `10.88.0.0/16` without conflict).
- `/system/df` is left out: it can take minutes on a busy host. Unused
  image sizes come from the image list instead.
- Not in C1: `crictl` for containerd and CRI-O, restart counts compared
  between saved runs, `memory.events` OOM counts, container MTU and DNS
  (those need namespace data: C2).
- navdev's Docker install hit two real faults on Rocky 10 that the checks
  now cover: Docker 29 on its iptables default with firewalld 2.x and no
  `iptables` (the daemon fails: `container.runtime`), then the nftables
  backend with `net.ipv4.ip_forward` off (the daemon refuses to start; on
  hosts where it does start, `container.forwarding`).

## What C2 built

- **`cmd/nav-collector`** with `pkg/collector/agent`: standard library only,
  no `net` package at all. 2.8 MB stripped, 1.10 to 1.24 MB gzipped for
  amd64 and arm64 (and ppc64le in packs). Tasks: `netns` (links with kind, MTU,
  state, master and peer index; addresses; IPv4 main-table routes;
  `resolv.conf` through `/proc/<pid>/root`), entered with `setns` on a
  locked OS thread that is thrown away afterwards, PID 0 being the host's
  own namespace; and `cgroup` (cgroup v2 `memory.current`, `memory.max`,
  `memory.peak`, `memory.events` oom and oom_kill, memory PSI avg10,
  `pids.current`). It deletes its own file on start (only when it runs
  from a `nav-collector.*` directory), sets `PR_SET_PDEATHSIG`,
  `GOMAXPROCS`, a soft `GOMEMLIMIT` and an RSS watchdog, stops at the
  request's deadline with `truncated`, and drops data to fit the output cap.
- **`pkg/collector`**: `CmdPlatform` (uname plus which of gzip, sha256sum,
  timeout and ionice exist), arch mapping, builds from `NAV_COLLECTOR_DIR`
  or embedded (`make build`: `pkg/collector/builds/gen.go` writes gzipped
  builds and a manifest nav checks on every push; the `embedcollector` tag
  embeds them; an embedded build must carry nav's own version). `Run`
  streams the gzipped build on stdin (`transport.Inputter`) with the
  request in a heredoc, so only the binary crosses stdin. The script is
  the one sketched above, wrapped in `sh -c` whatever the login shell. The
  SHA-256 is compared with `sha256sum < file | cut`, which works with GNU,
  BusyBox and macOS alike.
- **Root path** as designed: upload only the binary as the user and print
  `dir=` (nav refuses anything not shaped like mktemp's
  `/.../nav-collector.XXXXXX`), then one `RunPrivileged` script re-checks
  that shape, copies the binary into a root-owned directory (first of
  `/run`, `/root`, `/var/tmp`, `/tmp` that allows exec), writes the
  request from its own heredoc, refuses to run without `sha256sum`, checks
  the size and hash as root, runs, and removes both directories. If sudo never ran, nav removes the upload as the user.
- **Container module**: with `collector_push: true` it sends the PIDs of
  every running container (rootful and rootless) once per run and attaches
  `netns` and `cgroup` to each container's facts, plus `collector` facts
  (ran, as_root, arch, source, sha256, duration, euid). New checks:
  `container.mtu` (bridge and network MTU above the uplink's without the
  collector; each container interface above the uplink with it, leaving
  out host, pasta and slirp4netns networking, where the interface MTU says
  nothing about the wire: rootless pasta reports 65520), `container.dns`
  (no nameserver, or a loopback nameserver other than Docker's embedded
  127.0.0.11), and `container.oom` from cgroup `oom_kill` and memory near
  its limit.
- **Policy**: `collector_push` (default false), `collector_run_as` (`auto`
  is root when sudo is allowed), `collector_dir`, `collector_timeout`,
  `collector_max_memory_mb`, `collector_cpus`, `collector_nice`, on a
  target or an access profile. `policy.collector_push: deny` in a
  project's `project.yaml` sets `collector_policy: deny` on every target
  after the inventory loads, which no inventory setting overrides.
- **Verified on navdev** from the Mac: user and root runs; `container.mtu`
  and `container.dns` reading two namespaces; the user run reporting
  `setns: operation not permitted (needs root)` for containers while
  cgroups still read; nothing left in `/run/user/1000`, `/dev/shm`, `/tmp`,
  `/var/tmp`, `/run` or `/root`, and no process afterwards. A push and run
  takes 0.5 s as the user and 1.5 s as root on the LAN. nav grew from
  14.8 MB to 18.7 MB with three builds embedded.

Moved to C3: Ed25519-signed packs and the `nav collector` commands,
goreleaser builds for the other four platforms, qemu-user smoke tests, and
recording pushes in the audit log (today the module logs each run at info
level and records it in facts). `collector.cgroup` (`systemd-run --scope`)
and a collector session shared by several modules (`Env.Collector`) wait
until a second module needs the collector.

## What C3 built

- **Supported platforms: amd64 and arm64, both embedded.** Hosts on any
  other CPU (32-bit ARM, big-endian ARM, 386, riscv64, ppc64le, s390x) are out of scope:
  nav reads them over plain SSH, and the collector reports that no build
  exists for that CPU. arm64 also covers 64-bit kernels with a 32-bit
  userland, since the collector is static.
- **Builds.** `pkg/collector/builds/gen.go` (run by `make build` and by
  goreleaser) builds both, gzips them, writes the manifest nav checks on
  every push, and fails if a build passes the 2.5 MB gzipped budget. They
  are 1.27 MB (amd64) and 1.15 MB (arm64) gzipped; nav is 18.0 MB with
  both embedded.
- **Release.** `.goreleaser.yaml` builds the collectors in a `before`
  hook and builds nav with `-tags=embedcollector`, so every release
  binary carries them. `nav collector list` shows the embedded builds and
  their hashes (for allow-listing on customer hosts), and `nav collector
  verify` checks them against the manifest.
- **No packs.** With every supported build embedded there is nothing for a
  separate pack to carry, so the signed-pack design above (Ed25519 packs,
  a cache, `nav collector import` and `fetch`, `collector_download`) was
  built, then removed again: no signing key to manage, no downloads, and
  air-gapped sites need nothing but nav itself. It is in git history
  (commit 9d0bdaa) if more platforms are ever needed.

Not done: recording pushes in an audit log, which waits for the
plan/apply phase's audit trail.

## What C4 built

- **Containers in `nav map`.** The container module is now a Mapper. Each
  running container on a rootful bridge network becomes a neighbour of its
  host, named `<host>/<container>`, with its address, MAC, runtime and
  image, role `container`, and a reported link from the host's veth (read
  through the collector: the container interface's link index names its
  peer in the host namespace) or, without the collector, from the bridge
  (`docker0`, `podman0`, a user network's bridge), with a note saying so.
  The observations carry the host's name, so they merge with the Linux
  module's. Rootless, host-network and `container:` containers have no
  place of their own on the wire and are left out. On navdev the map shows
  `[veth1a761b4] -- navdev/web (nginx) 172.17.0.2` under navdev.
- **`container.switch-mtu`** (joiner, needs a saved map): the largest MTU
  any bridge-networked container uses (from the collector) against the
  MTU of the switch port at the other end of the host's uplink. It runs
  only when that port is on a managed switch with a known MTU.
- **`container.lan-overlap`** (joiner, needs a saved map): addresses of
  other devices in the site's map that fall inside one of the host's
  rootful container networks, which those containers cannot reach.
- **`container.forwarding`** now also checks, through sudo, that Docker's
  own rules are still in place: the `docker-bridges` nftables tables with
  the nftables backend, or DOCKER rules in a FORWARD chain that drops by
  default with the iptables backend (from the engine's
  `FirewallBackend`), since a firewall reload or an `nft flush` removes
  them.

## What C5 built

- **Kernel-enforced collector.** Right after deleting itself the
  collector applies a Landlock ruleset to every thread
  (`syscall.AllThreadsSyscall`, after `PR_SET_NO_NEW_PRIVS`): no creating,
  writing, truncating, renaming or removing any file, and on Landlock ABI
  4 and later (Linux 6.7+) no TCP bind or connect. Reads (`/proc`, `/sys`,
  netlink, `setns`, `statfs`, the read probe's `O_DIRECT` reads) still
  work. On ABI 6 it also scopes abstract unix sockets to itself (the
  signal scope is left off: before Linux 6.15 it blocks the signals
  `AllThreadsSyscall` sends between the collector's own threads). The response says what was enforced (`landlock ABI 6: no file
  writes, no TCP, no abstract sockets` on navdev), with each
  gap spelled out on older kernels, and nav keeps it in the collector
  facts. The `container.collector-sandbox` and `netfs.collector-sandbox`
  checks warn when a run had no Landlock at all. `collector_sandbox`
  sets the policy: `warn` (default: run with whatever the kernel gives),
  `files` (refuse, exit 95, without the file rules) or `full` (also
  without TCP rules, so Linux 6.7+). A test re-executes itself under
  Landlock on navdev and checks that a write, a remove and a TCP listen
  are refused while a read works.
  Landlock also stops a sandboxed process, root included, from
  inspecting processes outside its sandbox: `/proc/<pid>/ns/*` and
  `/proc/<pid>/root` give "permission denied" once it is on (mountinfo,
  mountstats, cgroup and comm stay readable). So before Lockdown the
  collector opens the network namespace and root directory of every PID
  a `netns` task names and records every process's mount namespace
  for `mounts`, and the tasks use those handles afterwards. Until
  this was fixed (2026-11-29) a root collector read no container
  namespaces; a test on navdev now checks that prepared handles work
  under Landlock and a late open is refused.
  What Landlock does not cover, even at full strength (connecting to
  pathname unix sockets such as `/var/run/docker.sock`, D-Bus or systemd,
  UDP, raw and netlink sockets, signals, `ptrace`, `mount`, `execve`), a
  second layer does (`agent.Restrict`, right after Lockdown, on every
  thread):
  - **Capabilities.** A root collector keeps only `CAP_SYS_ADMIN` (to
    join network namespaces) and `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`
    (to read other users' `/proc/<pid>/mountstats` and such). Without
    `CAP_NET_ADMIN`, netlink messages and ioctls cannot change routes,
    links or addresses, so netlink dumps stay read-only.
  - **A seccomp filter** (classic BPF, `SECCOMP_FILTER_FLAG_TSYNC`).
    `socket` only for `AF_NETLINK` and no `socketpair`, so no unix, UDP,
    TCP or raw sockets at all; `kill` and `tgkill` only to itself; `setns`
    only into network namespaces; `clone` without namespace flags and
    `clone3` answered with ENOSYS; and no `ptrace`, `process_vm_*`,
    `pidfd_*`, `execve`, `mount` and the new mount API, `chroot`,
    `pivot_root`, `unshare`, `open_by_handle_at`, `bpf`,
    `perf_event_open`, modules, `kexec`, `reboot`, clock and hostname
    changes, keyrings, `userfaultfd`, `io_uring`, setuid/setgid/capset,
    or (amd64) `iopl`, `ioperm` and x32 syscalls. A syscall from another
    architecture kills the process. It is a deny-list on purpose: an
    allow-list would have to track every syscall each Go release's
    runtime makes, and one missed would kill the collector on some host.
  The response's sandbox text lists all three layers and any gap;
  `*.collector-sandbox` warns when Landlock or the seccomp filter is
  missing, and `collector_sandbox: full` refuses to run without both
  (and Landlock's TCP rules). A test on navdev runs the whole sandbox
  in a child, as the login user and as root, and checks every refusal
  above and that netlink, new threads, its own signals and a prepared
  network namespace still work.
- **Container files are read inside the container's root.** The one file
  read through `/proc/<pid>/root` (`etc/resolv.conf`) is opened with
  `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`, non-blocking, and
  read only when it is a regular file, so a container's absolute symlink
  cannot point the root collector at host files and a FIFO cannot hang
  it. Kernels before 5.6 walk the path refusing every symlink.
- **containerd and CRI-O** (Kubernetes nodes) through `crictl` with an
  explicit `--runtime-endpoint` on `/run/containerd/containerd.sock` or
  `/run/crio/crio.sock`, as root: `version`, `ps -a`, `pods` and `images`,
  all `-o json`. Older attempts of a container collapse to the newest,
  whose CRI attempt number is its restart count; pods are named
  `namespace/name`. A containerd without its CRI plugin (Docker's own) is
  skipped silently. Tested on recorded-shape output; the lab has no CRI
  runtime.
- **Vulnerability hook.** nav does not scan images. `nav container images`
  lists the images running on the selected targets with their repo
  digests (`--refs` prints one reference per line for a scanner), and
  `container.image-cves` reads Trivy or Grype JSON reports from
  `container_cve_reports` (globs on this machine), matches them to running
  containers by image ID or repo digest, and fails at
  `container_cve_fail` (critical) or warns at `container_cve_warn` (high),
  with counts, how many are fixable and example IDs. Images with no report
  are named so they can be scanned.

## Phased implementation plan

Each phase ends merged to `develop` with tests, docs and the inventory
examples updated, and is usable on its own.

| Phase | Scope | Done when |
|-------|-------|-----------|
| **C1. Containers without push** (built) | `pkg/container` model; SSH unix-socket forwarding in `transport.SSH`; GET-only Docker and Podman API client; CLI fallbacks (`docker`/`podman inspect`, `crictl -o json`); `modules/container` Collect; checks that need no namespace data: state, restart-loop, health, exposure (with firewall facts), image-age, limits, subnets, disk, logs, and oom from `OOMKilled`; env redaction; `containers:` options in examples and navigator.yaml | `nav collect` and `nav check` show containers on navdev with Podman (rootless and rootful) from a Mac, over socket and over CLI |
| **C2. Collector and push** (built) | `cmd/nav-collector`, `pkg/collector` protocol and Session, `pkg/collector/agent` tasks (`runtime.inventory`, `netns.scan`, `cgroup.stats`), upload script with directory search, noexec detection, self-delete, sweep, limits, deadline, the root path through `RunPrivileged`; `Env.Collector`; embedded builds through `make build` and the `embedcollector` tag; `collector:` options and the project `policy:`; push logging; container.mtu, container.dns, oom from cgroups | `nav check` on navdev pushes, runs as user and as root, leaves nothing behind (checked by listing the candidate directories), and falls back cleanly with push denied or `/run/user` noexec |
| **C3. Packaging and integrity** (built) | goreleaser collector builds for all seven platforms, collector pack, Ed25519 signing in CI with the public key compiled in, embedded manifest, `nav collector list`, `import`, `fetch` and `verify`, cache dir, size budget check in CI, qemu-user smoke tests | a release candidate built in CI embeds three builds, its pack verifies offline on Mac and Windows, and a tampered pack is refused |
| **C4. Network depth and the map** (built) | containers as map devices behind host bridges (veth peers), `topology.container-mtu-mismatch` against the switch port, subnet overlap against the site map, container.forwarding with iptables via sudo | `nav map` on the lab shows navdev's containers and the MTU check carries through to switch1's port (read-only) |
| **C5. Extensions** (built, except Kubernetes nodes) | CVE hook (image digests and SBOM export for an external scanner), minimal CRI client in the collector, Landlock and seccomp hardening, Kubernetes node integration once the Kubernetes phase starts | as each lands |

C1 is useful by itself and does not depend on any decision below. C2 and
C3 are where the open questions matter.

## Open questions for John

My recommendation is listed first in each; I will proceed on these unless
you say otherwise.

1. **Is push opt-in?** Recommend **off by default**, enabled once per
   device type in an access profile (`collector.push: true`), and
   deniable per project. The alternative, on by default, makes deep
   container checks work out of the box but runs our binary on every
   customer host the first time someone types `nav check`.
2. **Which builds are embedded?** Recommend **amd64, arm64 and arm (v6)**,
   about 5 MB extra on a 15 MB nav, with everything else in the pack.
3. **Downloads during a run?** Recommend **never by default**; `nav
   collector fetch` or `collector.download: true` when wanted.
4. **Redact container env values by default?** Recommend **yes**.
5. **Containers in `nav map`?** Recommend **yes, in C4**, as devices
   behind their host's bridge, hidden with a flag for busy hosts.
6. **Lab runtime:** may I install Podman on navdev (and optionally Docker
   CE) for C1 testing? It is a change to the lab box, so I will ask
   before doing it.
