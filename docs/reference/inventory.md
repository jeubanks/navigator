# Inventory reference

The inventory is a YAML file, `navigator.yaml`. `nav init` writes one with
every option listed and the unused ones commented out, so the file itself
is a good reference. [examples/inventory.yaml](../../examples/inventory.yaml)
is a full example.

Secrets never go in this file. Wherever a password, key or community is
needed, you write a *reference*; see [Credential references](#credential-references).

```yaml
defaults:   {...}    # settings every target starts from
access:     {...}    # access profiles: how to log in to each type of device
targets:    [...]    # the devices
discovery:  {...}    # settings for nav discover and nav scan (optional)
drift:      {...}    # settings for nav diff (optional)
```

- [defaults](#defaults)
- [access](#access)
- [targets](#targets)
- [Module vars](#module-vars)
- [discovery](#discovery)
- [drift](#drift)
- [Credential references](#credential-references)
- [project.yaml](#projectyaml)

## defaults

```yaml
defaults:
  transport: ssh              # local, ssh, api, snmp, kubeconfig
  user: admin                 # never applied to snmp targets
  timeout: 30s                # whole run per target; --timeout wins
  credentials: agent          # never applied to snmp targets
  become_credentials: password
  ssh:
    known_hosts: [~/.ssh/known_hosts]   # default: the site's own, or ~/.ssh/known_hosts
    connect_timeout: 10s
    port: 22
    keepalive: 30s            # negative turns keepalives off
    max_sessions: 8           # commands at once on one connection
```

## access

Access profiles hold how nav reaches each type of device. See
[Access profiles and credentials](../guides/access-and-credentials.md).

```yaml
access:
  <name>:
    match:                     # every condition set must hold; none = only targets that name it
      kind: [host]             # host, switch, cluster
      platform: [linux]
      groups: [lab]            # any of these
      labels: {site: dc1}      # all of these
    discover: false            # true: nav discover may log in to new devices with this profile
    transport: ssh             # when set, the profile applies only to targets with this transport
    port: 22
    user: admin
    credentials: keyring:<name>
    become_credentials: password
    timeout: 30s
    kubeconfig: ~/.kube/config
    context: prod
    vars: {}                   # module vars, merged key by key under the target's vars
```

For every value, the most specific source wins: the target's own field,
profiles the target names in `access:`, profiles matched by group or
label, by platform, by kind, then `defaults`. SNMP targets take `user`,
`port` and credentials only from profiles with `transport: snmp`.

## targets

```yaml
targets:
  - name: web-1                # required, unique
    kind: host                 # required: host, switch, cluster
    platform: linux            # linux, routeros, snmp, kubernetes, or a vendor name over snmp
    address: 10.0.10.11        # IP or DNS name
    port: 22
    transport: ssh             # local, ssh, api, snmp, kubeconfig
    user: ops
    credentials: file:~/.ssh/nav_ed25519
    become_credentials: ssh    # sudo: password, keyring:<name> or ssh
    access: [breakglass]       # profiles by name, above the matched ones
    timeout: 60s
    groups: [web, dc1]
    labels: {site: dc1, role: web}
    vars: {}                   # module settings; see below
    kubeconfig: ~/.kube/config # clusters only
    context: prod
```

Which module reads a target:

| platform | transport | Module |
|----------|-----------|--------|
| `linux` | `ssh` or `local` | `linux`, `container`, `netfs` |
| `routeros` | `ssh` or `api` | `mikrotik` |
| any (`snmp`, `ios`, `routeros`...) | `snmp` | `snmp` |
| `kubernetes` | `kubeconfig` | `kubernetes` (a stub for now) |

`platform: snmp` implies `transport: snmp`. `transport: local` reads the
machine nav runs on (Linux only).

## Module vars

Vars tune what modules read and how strictly they judge it. Set them in
an access profile for a whole device type, or on one target. Defaults
shown.

### Linux hosts

```yaml
vars:
  sudo: true                       # passwordless sudo for root-only reads (without become_credentials)
  load_warn_per_cpu: 2.0
  mem_warn_pct: 10                 # % memory available
  mem_fail_pct: 5
  fs_warn_pct: 85                  # % space or inodes used
  fs_fail_pct: 95
  net_require_default_route: true
  net_probe_gateway: true          # ping each default gateway twice
  net_dns_probe: true              # send one DNS query to each resolver
  net_dns_test_name: ""            # a name that must resolve
  net_min_speed_mbps: 1000         # 0 off
  net_expected_mtu: 0              # 0 off
  net_counter_sample_s: 2          # seconds between two counter reads; 0 off
  if_error_warn_pct: 0.1
  if_drop_warn_pct: 0              # 0 off
  net_expect_forwarding: false     # unset: warn when forwarding is on and nothing explains it
  net_ignore_interfaces: [eno2, "wl*"]
```

### MikroTik RouterOS

```yaml
vars:
  cpu_warn_pct: 80
  cpu_fail_pct: 95
  mem_warn_pct: 10                 # % free
  mem_fail_pct: 5
  storage_warn_pct: 10             # % free
  storage_fail_pct: 5
  temp_warn_c: 70
  temp_fail_c: 85
  if_error_warn_pct: 0.1
  max_routes: 20000                # skip reading routes beyond this many
  # REST API only (transport: api)
  rest_scheme: https               # https or http
  tls_ca_file: ~/site-ca.pem
  tls_fingerprint: <sha256 hex of the certificate>
  tls_insecure: false
```

### SNMP

The same thresholds as RouterOS (`cpu_*`, `mem_*`, `storage_*`, `temp_*`,
`if_error_warn_pct`, `max_routes`), plus:

```yaml
vars:
  snmp_version: 2c                 # 1, 2c or 3
  snmp_transport: udp              # udp or tcp
  snmp_timeout: 5s                 # per request
  snmp_retries: 2
  snmp_max_repetitions: 20         # GETBULK size, at most 100
  snmp_max_rows: 50000             # per table column
  # v3
  snmp_user: nav-ro                # default: the target's user
  snmp_security_level: authPriv    # noAuthNoPriv, authNoPriv, authPriv
  snmp_auth_protocol: sha          # md5, sha, sha224, sha256, sha384, sha512
  snmp_priv_protocol: aes          # des, aes, aes192, aes256, aes192c, aes256c
  snmp_priv_credentials: keyring:<name>
  snmp_context: ""
```

For v1 and v2c, `credentials` is the community; for v3 it is the auth
password.

### Time sync (all of the above)

```yaml
vars:
  ntp_check: true
  ntp_offset_warn_ms: 100
  ntp_offset_fail_ms: 1000
  ntp_max_stratum: 0               # 0 off
  ntp_min_sources: 1
  ntp_servers: [10.0.0.1]          # unset: not checked
  ntp_skew_warn_ms: 500
  ntp_skew_fail_ms: 2000
```

### Containers and the collector (Linux)

See [Containers](../guides/containers.md#settings) for the full list:
`container_*` and `collector_*`.

### NFS and SMB (Linux)

See [NFS and SMB file shares](../guides/file-shares.md#settings) for the
full list: `netfs_*`, `nfs_*`, `smb_*` and `samba_*`.

## discovery

All optional. See [Discovery and maps](../guides/discovery-and-maps.md).

```yaml
discovery:
  networks:
    dc1:                                   # nav discover --network dc1
      ranges: [10.0.10.0/24, 10.0.20.1-50] # swept first; auto = this machine's subnets
      scope: [10.0.0.0/16]                 # hard boundary
      depth: 2                             # neighbour hops (default 3)
      timing: cautious                     # cautious, balanced or aggressive
  credentials:                             # logins to try on new devices, after discover: true profiles
    routeros: [keyring:mikrotik-ro, {user: nav-ro, credentials: "file:~/.ssh/nav_ed25519"}]
    linux: [access:linux, agent]           # access:<name> names a profile
    snmp: [keyring:snmp-ro]                # v2c communities for the sweep and SNMP mapping
  ignore:                                  # never contacted or proposed
    - 10.0.0.250
    - 10.0.99.0/28
```

Without a `discover: true` profile or a `discovery.credentials` entry,
nav never logs in to a device that is not in `targets`.

## drift

```yaml
drift:
  ignore:
    - "routes"          # no dot: matches any one segment, so every routes.* key
    - "system.kernel"   # with a dot: this exact key
```

Facts that change on their own (uptime, counters, usage, learned MAC and ARP tables) are always left
out unless `nav diff --all`.

## Credential references

| Reference | Means | Works for |
|-----------|-------|-----------|
| *(empty)* | SSH agent, then `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa` | SSH |
| `agent` | SSH agent only | SSH |
| `file:<path>` | one private key file (no passphrase) | SSH |
| `keyring:<name>` | the OS keyring, stored with `nav keyring set <name>` | SSH, SNMP, API, sudo |
| `password` | ask on the terminal once per run | SSH, SNMP, API, sudo |
| `env:<VAR>` | an environment variable | SNMP, API |

`become_credentials` (sudo) takes `password`, `keyring:<name>` or `ssh`
(reuse the login password). Empty means passwordless `sudo -n`, used only
when `vars.sudo: true`.

## project.yaml

Each project has a `project.yaml` at
`<state dir>/projects/<project>/project.yaml`. nav writes it; the one
setting you might edit by hand is the policy:

```yaml
policy:
  collector_push: deny        # allow (default) or deny: forbid the collector for this customer
```
