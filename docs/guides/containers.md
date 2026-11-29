# Containers

The `container` module reads Docker, Podman (rootful and rootless),
containerd and CRI-O on Linux hosts, and checks them for the things that
bite in the field: crash loops, OOM kills, ports open to the world, image
drift, subnets that clash with the customer's LAN, MTU trouble and logs
that fill the disk.

It runs on every Linux target automatically. There is nothing to install
on the host.

```sh
nav check -m container
nav check -t app-1 -m container -o json
nav collect -t app-1 -m container       # the containers, networks and images themselves
```

## How nav reads containers

In order of preference:

1. **The runtime's API over SSH.** nav forwards the runtime's unix socket
   (`/var/run/docker.sock`, the Podman sockets) over the SSH connection it
   already has. It only sends `GET` requests to a fixed list of read
   endpoints; anything else is refused in code. Nothing runs on the host
   and no port is opened.
2. **The runtime's CLI** (`docker inspect`, `podman inspect`, `crictl`),
   through sudo when you allow it.

What the login user needs:

- **Docker**: membership of the `docker` group, or sudo
  (`become_credentials` or `vars.sudo: true`). Note that the `docker`
  group is effectively root on that host.
- **Rootless Podman**: nothing extra; nav reads the login user's own
  containers. nav never starts `podman.socket`; if it is not running, nav
  uses the CLI.
- **Rootful Podman, containerd, CRI-O**: sudo.

Some hardened hosts turn off SSH socket forwarding
(`AllowStreamLocalForwarding no`). nav notices and falls back to the CLI.
`vars: {container_socket_forward: false}` skips the socket entirely.

Environment variable *values* are never collected, only their names
(`container_redact_env: true`, the default).

## Reading the checks

A real run on a lab host:

```
navdev  container  container.runtime       pass  docker 29.10.1 (socket, 2 containers), podman 6.1.4 (cli+sudo, 0 containers), podman-rootless 6.1.4 (socket, 1 container)
navdev  container  container.restart-loop  fail  docker/flappy is in a restart loop (189 restarts, last exit 1)
navdev  container  container.exposure      warn  docker/web publishes 8080/tcp on all addresses (container port 80); docker's own firewall rules let it in whatever firewalld allows
navdev  container  container.image-age     warn  docker/flappy image busybox was built 200 days ago (over 180)
navdev  container  container.logs          warn  docker/flappy logs to json-file with no max-size, so its log grows without limit
navdev  container  container.dns           skip  container resolv.conf not read (collector_push is off)
```

Containers are named `<runtime>/<name>`. Every check, what it means, and
the usual fix is in the
[check reference](../reference/checks.md#containers). Two that surprise
people:

- **`container.exposure`**: Docker writes its own firewall rules, which
  sit in front of firewalld and ufw. A port published on `0.0.0.0` is
  reachable from the network even when `firewall-cmd --list-all` says it
  is closed. Publish on one address (`-p 127.0.0.1:8080:80`), or list the
  ports you mean to expose in `container_expose_allow`.
- **`container.subnets`**: Docker's default pools (`172.17.0.0/16`,
  `172.18.0.0/16` and up) often overlap customer networks in
  `172.16.0.0/12`. When they do, the host routes that range to its bridge
  and every real host in it becomes unreachable from the box. Set
  `default-address-pools` (and `bip`) in `/etc/docker/daemon.json` to a
  range the site does not use.

## Containers on the map

Containers appear in `nav map` behind their host's bridge, and nav carries
their MTU through the saved map to the switch port the host plugs into
(`container.switch-mtu`), and checks their subnets against every address
on the map (`container.lan-overlap`). Run `nav discover` or `nav map
--save` first so there is a map to compare with.

## Vulnerability reports

nav does not scan images itself. It tells you exactly what is running so
your scanner can, then reads the scanner's reports back:

```sh
nav container images                  # each image a container runs, with its digest
nav container images --refs | xargs -n1 trivy image --format json --quiet --output-dir ./cve-reports
```

Then point nav at the reports:

```yaml
vars:
  container_cve_reports: ["~/cve-reports/*.json"]   # Trivy or Grype JSON, on this laptop
  container_cve_fail: critical      # severity that fails container.image-cves ("none" turns it off)
  container_cve_warn: high
```

`container.image-cves` then reports per host which running containers
have findings, and which images have no report yet.

## The collector

Some things can only be seen from inside each container's network
namespace and cgroup: the container's own interfaces and MTU, its routes
and `resolv.conf`, its memory pressure and OOM kill counts. For those,
nav can copy a small helper to the host, run it once, and let it delete
itself:

```yaml
access:
  linux:
    match: {platform: linux}
    vars:
      collector_push: true
```

What happens on the host:

- nav sends `nav-collector` (about 1.2 MB, Linux amd64 or arm64) over the
  existing SSH session into a private tmpfs directory, checks its
  SHA-256, runs it, and it removes its own file as its first act.
- It runs at `nice 19`, with a memory cap (`collector_max_memory_mb`,
  256) and a time limit (`collector_timeout`, 60s).
- It runs under Landlock, so the kernel itself forbids it from writing
  any file and, on Linux 6.7 and later, from opening any TCP connection.
  Older kernels (RHEL 9, Ubuntu 22.04, Debian 12) give the file rules
  only; a kernel without Landlock gives none, and the
  `*.collector-sandbox` checks warn.
- A seccomp filter and a smaller capability set cover what Landlock
  cannot: the collector opens no socket but netlink (so not the Docker
  socket), runs no program, mounts nothing, does not trace or signal
  other processes, and as root keeps only the capabilities it needs to
  enter network namespaces and read `/proc`. Set `collector_sandbox:
  files` to refuse to run without Landlock's file rules, or `full` to
  also require its TCP rules and the seccomp filter.
- It runs as root through sudo when you allow sudo
  (`collector_run_as: auto`, the default), else as the login user and
  reads what that user can.

With it on, `container.mtu`, `container.dns` and `container.oom` read
each container directly, the map places each container on its own veth,
and the file-share checks can see NFS mounts inside containers.

Things to know before you turn it on at a customer:

- It is off by default, and a project can forbid it for every site with
  `policy.collector_push: deny` in its `project.yaml` (see
  [Projects and sites](projects-and-sites.md#project-policy)).
- Hosts where every writable directory is `noexec`, or with fapolicyd or
  other application allow-listing, refuse to run it. nav says so ("no
  writable directory on the target allows running programs") and carries
  on without it.
- `nav collector list` shows the builds inside your nav and their hashes,
  and `nav collector verify` checks them. A nav built with plain
  `go build` has none; build with `make build`.

The design notes are in [remote-collector.md](../remote-collector.md).

## Settings

All of these are vars, so set them on the `linux` access profile for every
host, or on one target. Defaults shown.

```yaml
vars:
  container_runtimes: [docker, podman, podman-rootless, cri]   # default: every runtime found
  container_socket_forward: true
  container_redact_env: true
  container_workers: 4               # inspect requests at once
  container_ignore: ["k8s_POD_*"]    # container names to leave out
  container_restart_warn: 5          # restarts before a warning; 0 off
  container_expose_allow: ["80/tcp", 443]   # ports you mean to publish on all addresses
  container_image_max_age_days: 180  # 0 off
  container_require_memory_limit: false
  container_cpu_overcommit: 2.0      # warn when CPU limits add up to more than this x host CPUs
  container_log_max_mb: 1024         # 0 off
  container_cve_reports: []
  container_cve_fail: critical
  container_cve_warn: high
  collector_push: false
  collector_run_as: auto             # auto, user or root
  collector_dir: ""                  # one directory to use instead of the search list
  collector_timeout: 60s
  collector_max_memory_mb: 256
  collector_cpus: 1
  collector_nice: 19
  collector_sandbox: warn            # warn, files or full
```
