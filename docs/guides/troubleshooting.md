# Troubleshooting

The problems people hit first, with the message nav prints and what to do.
When nav seems to be looking at the wrong devices or the wrong files,
start with:

```sh
nav project show            # which project, site, inventory and keyring this command uses
nav inventory show <target> # every setting for one target, and where it came from
nav check -t <target> -v    # verbose logging to stderr
```

## Running nav

### `no module supports kind "host" platform "darwin"`

You ran `nav check` with no inventory on a Mac (or Windows) laptop. With
no inventory nav looks at the local machine, and it only inspects Linux
locally. Create an inventory with `nav init`, or point at one with `-i`.

### nav uses the wrong inventory

nav looks for the inventory in this order: `-i <file>`, then
`NAVIGATOR_INVENTORY`, then the current project site's `navigator.yaml`,
then `./navigator.yaml` in the current directory. `nav project show`
prints which one it picked. `nav project use --none` goes back to the
default project.

## Logging in

### `no transport set for remote address`

The target has an address but nav does not know how to reach it. Add
`transport: ssh` (or `snmp`, `api`) to the access profile or to
`defaults`:

```yaml
defaults:
  transport: ssh
```

### `is not in known_hosts ... verify it, then add it`

nav will not trust a host key it has not seen. Check the fingerprint in
the message against the device, then:

```sh
nav known-hosts add 10.0.10.2        # shows the fingerprint and asks
nav known-hosts import               # or copy what ~/.ssh/known_hosts already trusts
```

In a project site, nav uses the site's own `known_hosts`, not
`~/.ssh/known_hosts`, so a key your `ssh` command trusts is not trusted
there until you import it.

### `HOST KEY MISMATCH`

The device offered a different key from the one on file. Either it was
reinstalled or replaced, or something is intercepting the connection.
Find out which before you `nav known-hosts remove` the old key and add the
new one.

### `unable to authenticate, attempted methods [none publickey]`

The login was refused. Check:

- the user (`nav inventory show <target>` prints it and where it came
  from);
- that your key is in the agent (`ssh-add -l`) or that `credentials:
  file:<path>` points at the right key;
- that the key is not passphrase protected when you use `file:`. nav
  never asks for passphrases; load such keys with `ssh-add` and use the
  agent.

On MikroTik RouterOS, a user that has an SSH key can no longer log in with
a password over SSH (unless `/ip ssh set always-allow-password-login=yes`).
Use the key, or the REST API.

### `no password stored for "<name>" in the OS keyring (service navigator/<project>)`

Inside a project nav reads that project's own keyring service. A password
stored before the project existed, or in another project, is not
visible. Store it again while the project is current:

```sh
nav keyring set <name>
```

or create projects with `--shared-keyring` if you want one shared set.

### `i/o timeout` on dial

nav cannot reach port 22 (or 161 for SNMP). Check routing, VPN, firewalls,
and that the address is right. `--ssh-connect-timeout 20s` gives slow
links longer.

### SNMP times out

- The community or v3 user is wrong: most agents simply do not answer.
- The device only allows SNMP from certain addresses; add your laptop.
- SNMP never takes credentials from `defaults` or SSH profiles. Make sure
  an access profile with `transport: snmp` matches the target
  (`nav inventory show <target>`).

## sudo

### Root-only checks skip with "sudo" in the message

nav was not allowed to use sudo on that host. Use one of:

- `vars: {sudo: true}` for passwordless sudo;
- `become_credentials: password`, `keyring:<name>` or `ssh`;
- `-K` for this run.

### The account got locked

nav checks a sudo password once per connection before using it, so one
wrong password is one failed attempt. If an account still locks
(`faillock` on RHEL and Rocky), check that the `keyring:` entry holds the
current password: `nav keyring set <name>` replaces it.

## Discovery and maps

### The scan finds hosts but no MAC addresses (macOS)

macOS hides the ARP table from apps without Local Network access. Allow
it for your terminal app in System Settings > Privacy & Security > Local
Network, then run the scan again.

### `nav discover` asks for `--range`

Your laptop is on more than one network, and nav will not guess which one
you mean. Pass `--range 10.0.10.0/24` or `--range auto:en0`.

### Devices outside my range show up in a scan

MikroTik devices announce themselves (MNDP) on the local segment, and nav
lists what it hears. Use `--no-mndp` to stop listening, and review the
list before you keep anything in `nav init`.

### Most topology checks say `skip`

The topology checks only compare a link when nav read both ends. Add the
neighbouring switches to the inventory, then `nav discover` (or `nav map
--save --rescan`) to refresh the map.

### `nav map` shows an old picture

Once a map is saved, `nav map` draws it without contacting anything. Use
`nav map --rescan` or `nav discover` to read the network again.

## Containers and the collector

### `container resolv.conf not read (collector_push is off)`

Not a problem. The check needs the collector to look inside each
container. Turn it on with `collector_push: true` if you want it; see
[Containers](containers.md#the-collector).

### `no writable directory on the target allows running programs`

Every writable directory on the host is mounted `noexec`, or fapolicyd
(or similar) blocks unknown programs. nav carries on without the
collector. Set `collector_dir` to a directory that allows execution, or
ask the customer to trust the collector's hash (`nav collector list`).

### `nav collector list` shows nothing

Your nav was built with plain `go build`. Rebuild with `make build` (or
the Windows steps in [Getting started](../getting-started.md)).

## Still stuck

Run the command again with `-v` and `-o json`, and keep both outputs. The
JSON has every check's details, and the verbose log shows each command
nav ran.
