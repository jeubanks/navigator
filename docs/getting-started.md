# Getting started

This guide takes you from nothing to a first health report on a real
network. Plan on about fifteen minutes. You need a laptop (Mac, Windows or
Linux) that can reach the devices, and a way to log in to them: an SSH key
or password for Linux hosts and MikroTik switches, or an SNMP community for
other switches.

nav only reads. Nothing in this guide changes a device.

## 1. Install nav

There are no published releases yet, so you build nav from the source. You
need [Go 1.24 or newer](https://go.dev/dl/) and git.

### macOS and Linux

```sh
git clone https://github.com/jeubanks/navigator.git
cd navigator
make build
sudo cp bin/nav /usr/local/bin/     # or anywhere on your PATH
nav version
```

### Windows (PowerShell)

Windows usually has no `make`, so run the two steps it would run:

```powershell
git clone https://github.com/jeubanks/navigator.git
cd navigator
go run ./pkg/collector/builds/gen.go
go build -trimpath -tags embedcollector -o bin\nav.exe ./cmd/nav
.\bin\nav.exe version
```

Copy `bin\nav.exe` to a folder on your `PATH`, or run it from where it is.

### Why not plain `go build`?

`make build` (and the Windows steps above) also builds a small Linux helper,
`nav-collector`, and packs it inside nav. nav only uses it when you ask for
the deeper container and file-share checks (see
[Containers](guides/containers.md)). A plain `go build ./cmd/nav` works for
everything else.

### Tab completion (optional)

```sh
nav completion zsh  > "${fpath[1]}/_nav"        # zsh
nav completion bash > /etc/bash_completion.d/nav # bash
nav completion powershell | Out-String | Invoke-Expression   # PowerShell, this session
```

## 2. Know where things live

nav keeps two kinds of things:

- **The inventory**, a YAML file called `navigator.yaml`. It lists the
  devices (nav calls them *targets*) and how to log in to them. It never
  holds a password, only a *reference* to where the password is kept.
- **Saved data**: maps, saved runs, baselines and per-site SSH host keys.
  These go in the state directory:
  - macOS and Linux: `~/.local/state/navigator`
  - Windows: `%LocalAppData%\navigator`

You can keep customers apart with *projects* and *sites*. `nav init` sets
one up for you, so you rarely need to think about paths. See
[Projects and sites](guides/projects-and-sites.md) when you do.

## 3. Run the setup wizard

```sh
nav init
```

`nav init` asks a handful of questions and builds the inventory for you:

1. **Project and site.** The project is the customer or job (`acme`), the
   site is the place or network (`hq`). Lowercase letters, digits, `-` and
   `_`.
2. **Networks to sweep.** It lists the subnets your laptop is on. If you
   are on more than one (say, office Wi-Fi plus a VPN), none is ticked for
   you: pick the one you mean, or type a range such as `10.0.10.0/24` or
   `10.0.10.1-50`.
3. **Device types.** For each kind of device (Linux hosts, MikroTik
   RouterOS, switches over SNMP) it asks once how nav logs in: the user,
   and where the password or key is. That answer becomes an *access
   profile* that every device of that type uses. If you choose the keyring,
   nav can store the password right there.
4. **A gentle sweep.** nav looks for live hosts without logging in to
   anything, then shows you what it found. Keep the devices you want and
   drop the rest. It then shows each device's SSH host key fingerprint and
   asks before trusting it.
5. **The first run.** nav writes the site's `navigator.yaml`, then collects
   facts and runs every check once, read-only, and saves the result as a
   baseline called `day0`. Later you can ask "what changed since day0?".

If the network is new to you, take the defaults and adjust later. You can
come back to any of this with `nav init --edit`.

Screen readers and very plain terminals: add `--accessible` for line by
line questions.

### Setting up the same site on another laptop

```sh
nav init --save-answers acme-hq.yaml     # record your choices (no secrets in it)
nav init --answers acme-hq.yaml          # replay them elsewhere, no questions
```

[examples/init-answers.yaml](../examples/init-answers.yaml) shows every
field.

## 4. Run your first checks

```sh
nav check
```

You get one row per check per device:

```
TARGET   MODULE    CHECK                   STATUS  MESSAGE
navdev   linux     linux.memory            pass    89.6% memory available
navdev   linux     linux.dns               warn    search domain "local" is under .local, which is reserved for mDNS ...
navdev   container container.restart-loop  fail    docker/flappy is in a restart loop (189 restarts, last exit 1)
switch1  mikrotik  mikrotik.storage        warn    7.2% storage free (1.1MiB of 16.0MiB)
switch1  mikrotik  mikrotik.ntp            fail    NTP client is turned off (/system ntp client set enabled=yes servers=...)
```

What the status words mean:

| Status | Meaning |
|--------|---------|
| `pass` | Looked fine. |
| `warn` | Works now, but is a risk or is degrading. Worth a look. |
| `fail` | Broken now, or about to break. Fix it. |
| `skip` | Nothing to judge (no BGP configured, say) or nav could not read what it needs. The message says which. |
| `error` | nav could not run the module on that device at all: a login failed, a host key is not trusted, a timeout. |

Every check is explained, with what to do about it, in the
[check reference](reference/checks.md).

The exit code is `0` when everything passed, `2` when any check failed or
a device could not be read, and `1` when nav itself hit an error (a bad
inventory, say). That makes `nav check` easy to use in scripts and CI.

## 5. Look around

A few things worth trying next:

```sh
nav collect -t switch1            # the raw facts behind the checks, for one device
nav collect -t switch1 -o yaml    # the same, as YAML (or -o json)
nav map                           # how the switches connect and where hosts plug in
nav ntp                           # just the clock checks, one row per device
nav tui                           # the same things in a full-screen terminal UI
nav diff day0                     # what changed since setup
```

To narrow any command to some devices:

```sh
nav check -t switch1              # one target by name (repeat -t for more)
nav check -g lab                  # a group
nav check -l role=core            # a label
nav check --kind switch           # all switches
nav check -m linux                # only one module's checks
```

## Where next

- [Running checks and collecting facts](guides/checks.md): reading the
  results, saving runs, scripting.
- [Access profiles and credentials](guides/access-and-credentials.md): how
  logins, sudo, SNMP and the keyring fit together.
- [Discovery and maps](guides/discovery-and-maps.md): finding devices and
  drawing the network.
- [Troubleshooting](guides/troubleshooting.md): the errors people hit
  first, and what fixes them.
