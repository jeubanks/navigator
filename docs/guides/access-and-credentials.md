# Access profiles and credentials

This guide covers how nav logs in: users, keys, passwords, sudo, SNMP
communities and SSH host keys. The short version:

- Write the login once per **device type**, in an *access profile*.
- Never put a password in `navigator.yaml`. Put a *reference* to it
  instead, usually `keyring:<name>`.
- Each project site trusts its own SSH host keys.

## Access profiles

At most sites every Linux box takes the same login, and so does every
switch. So instead of repeating the user and key on each target, you
describe it once:

```yaml
access:
  linux:
    match: {platform: linux}
    transport: ssh
    user: ops
    credentials: file:~/.ssh/nav_ed25519
    become_credentials: keyring:ops-sudo

  routeros:
    match: {platform: routeros}
    transport: ssh
    user: nav-ro
    credentials: file:~/.ssh/nav_ed25519

  snmp-ro:
    match: {platform: snmp}
    transport: snmp
    credentials: keyring:snmp-ro
    vars: {snmp_version: 2c}

targets:
  - {name: web-1, kind: host, platform: linux, address: 10.0.10.11}
  - {name: sw-core-1, kind: switch, platform: routeros, address: 10.0.0.2}
  - {name: sw-access-1, kind: switch, platform: snmp, address: 10.0.0.21}
```

Each target picks up the profile whose `match` fits it. `nav init` writes
these profiles for you, one per device type you choose.

### What `match` can test

```yaml
match:
  kind: [host]              # host, switch, cluster
  platform: [linux]         # linux, routeros, snmp, ...
  groups: [dc1-core]        # the target is in any of these groups
  labels: {site: dc1}       # the target has all of these labels
```

Every condition you set must hold. A profile with no `match` is only used
by targets that name it, which is handy for a break-glass login:

```yaml
access:
  breakglass:
    user: root
    credentials: password

targets:
  - name: old-box
    kind: host
    platform: linux
    address: 10.0.10.99
    access: [breakglass]
```

### Which value wins

When several places set the same value, the most specific one wins:

1. the target's own field,
2. profiles the target names in `access:`,
3. profiles matched by group or label,
4. profiles matched by platform,
5. profiles matched by kind,
6. `defaults`.

Profile `vars` merge key by key, so a site-wide profile can add NTP
servers on top of the `linux` profile's thresholds.

When you are not sure where a value came from, ask:

```sh
nav inventory show web-1
```

```
TARGET  FIELD     VALUE       FROM
web-1   kind      host        target
web-1   platform  linux       target
web-1   address   10.0.10.11  target
web-1   user      ops         access linux (platform linux)
```

`nav inventory access` lists every profile and the targets it applies to.

### Transports

nav needs to know how to reach each target: `ssh`, `snmp`, `api`
(RouterOS REST), `local` (this machine) or `kubeconfig`. It takes the
transport from the target, then its profiles, then `defaults`.
`platform: snmp` implies `transport: snmp`. A host or switch with a
remote address and no transport set anywhere goes over `ssh`;
`nav inventory show` says so ("remote address (ssh)").

## Credential references

`credentials:` (and `become_credentials:`) hold where the secret is, never
the secret. nav will not use a plain password: a profile with one stops
the file from loading, and a target with one fails to log in.

| Reference | Means | Works for |
|-----------|-------|-----------|
| *(empty)* | SSH agent keys, then `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa` | SSH |
| `agent` | SSH agent keys only | SSH |
| `file:~/.ssh/nav_ed25519` | this private key file | SSH |
| `keyring:<name>` | a password stored with `nav keyring set <name>` | SSH, SNMP, API, sudo |
| `password` | ask on the terminal once per run | SSH, SNMP, API, sudo |
| `env:<VAR>` | an environment variable, for CI | SNMP, API |

Keys with a passphrase cannot be used through `file:`; nav never asks for
or stores passphrases. Load them into your SSH agent instead
(`ssh-add`), and leave `credentials` empty or set it to `agent`.

`-k` on the command line uses password login for every selected SSH
target for one run, and asks for each password up front.

### The keyring

```sh
nav keyring set navdev           # asks for the password twice and stores it
nav keyring set navdev --stdin   # read it from stdin instead
nav keyring delete navdev
```

The keyring is the OS's own: Keychain on macOS, Credential Manager on
Windows, Secret Service (GNOME Keyring, KWallet) on Linux.

**Each project has its own keyring.** Inside project `acme`, nav stores
and reads secrets under the service `navigator/acme`, so two customers
never share a stored password. A password you stored before you created
the project is not visible inside it. Run `nav keyring set` again while
the project is current, or create the project with `--shared-keyring` to
use the shared `navigator` service. `nav project show` prints which
keyring service is in use.

## sudo

Some reads need root (firewall rules, socket owners, `lldpctl`, rootful
Podman). Tell nav how to use sudo:

| Setting | Means |
|---------|-------|
| `vars: {sudo: true}` | passwordless sudo (`sudo -n`, never hangs) |
| `become_credentials: password` | ask for the sudo password once per run |
| `become_credentials: keyring:<name>` | the sudo password from the keyring |
| `become_credentials: ssh` | reuse the login password (only when the login itself is a password from a prompt or the keyring) |

`-K` asks for the sudo password of every selected host for this run.

nav checks the sudo password once per connection before using it, so a
wrong password costs you one failed attempt, not one per command. That
matters on RHEL and Rocky, where PAM locks an account after a few
failures.

Without sudo nav still runs; the root-only parts skip and say why.

## SNMP

SNMP targets use the same profiles with `transport: snmp`. The
`credentials` reference is the v2c community, or the v3 auth password.

```yaml
access:
  snmp-ro:                           # v2c
    match: {platform: snmp}
    transport: snmp
    credentials: keyring:snmp-ro     # nav keyring set snmp-ro, then type the community
    vars:
      snmp_version: 2c

  snmpv3-dist:                       # v3 authPriv
    match: {groups: [dist]}
    transport: snmp
    credentials: keyring:snmpv3-auth
    vars:
      snmp_version: 3
      snmp_user: nav-ro
      snmp_auth_protocol: sha256
      snmp_priv_protocol: aes
      snmp_priv_credentials: keyring:snmpv3-priv
```

For safety, an SNMP target only takes `user`, `port` and credentials from
its own fields and from profiles with `transport: snmp`. It never inherits
them from `defaults` or from an SSH profile, so an SSH password can never
go out on the wire as a community string.

## MikroTik RouterOS

Over SSH (any RouterOS version) a key is the easy path. Note that RouterOS
stops accepting SSH *passwords* for a user as soon as that user has a key,
unless `/ip ssh set always-allow-password-login=yes`.

Over the v7 REST API set `transport: api` on the target (the switch needs
`www-ssl` on). RouterOS certificates are usually self-signed, so either
trust your CA with `vars: {tls_ca_file: ~/site-ca.pem}` or pin one
certificate with `tls_fingerprint` on the target. A `routeros` profile for
SSH and a `routeros-api` profile for REST can sit side by side; each target
picks one with its `transport`.

## SSH host keys

nav checks every SSH host key, like `ssh` does, and never trusts a new one
silently.

- In the **default project** (no project selected) nav uses
  `~/.ssh/known_hosts`, the same file as your `ssh` command.
- In a **project site**, nav uses the site's own `known_hosts`. Two
  customers that both use `10.0.0.1` never vouch for each other's keys.

```sh
nav known-hosts list                # which targets are trusted, and where
nav known-hosts import              # copy keys you already trust from ~/.ssh/known_hosts
nav known-hosts add -g switches     # fetch keys (no login), show fingerprints, ask
nav known-hosts add 10.0.10.2       # one host
nav known-hosts remove 10.0.10.2    # after a reinstall changed its key
```

Check the fingerprint against the device before you say yes. If a host's
key changed, `add` refuses it; find out why (a rebuild, a swapped unit, or
something worse) before you `remove` the old key.

## Letting discovery log in

`nav discover` only proposes new devices. It logs in to a device that is
not in the inventory only when you allow it, by setting `discover: true`
on a profile that matches it, or by listing logins under
`discovery.credentials`. Leave it off on networks where you have only
been cleared for specific devices. See
[Discovery and maps](discovery-and-maps.md).
