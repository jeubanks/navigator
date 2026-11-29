# Projects and sites

If you look after more than one customer, keep each one in its own
*project*. A project has one or more *sites*: a building, a data centre,
a network. Each site has its own:

- inventory (`navigator.yaml`),
- saved maps, saved runs and baselines,
- SSH `known_hosts`,

and each project has its own keyring service. Nothing crosses from one
customer to another, even when two customers both use `192.168.1.0/24`.

If you only ever work on one network, you can skip all of this. With no
project selected nav uses `./navigator.yaml` (or `-i <file>`) and keeps
its data straight under the state directory. That is the *default
project*.

## Creating a project

The easy way is `nav init`, which creates the project and site and walks
you through the rest. To do it by hand:

```sh
nav project add acme --description "ACME Corp" --site hq --use
```

That creates project `acme` with site `hq` and makes it current. The site
starts with an empty inventory. Fill it with `nav init --edit`, or with a
sweep:

```sh
nav discover --range 10.20.0.0/24 --write
```

Already have an inventory file?

```sh
nav project add acme --import ./navigator.yaml --site hq --use    # copy it in
nav project add acme --inventory ~/git/acme-inv/hq.yaml --use     # use it where it is
```

`--inventory` is useful when the inventory lives in a git repository your
team shares.

To keep a customer's data on an encrypted volume:

```sh
nav project add acme --dir /Volumes/acme-secure/navigator --use
```

## Adding sites

```sh
nav site add branch-2 --description "Leeds office" --use
nav site add dc1 --import ./dc1.yaml
nav site list            # * marks the current site
nav site default hq      # the site used when none is named
```

## Choosing where a command runs

nav picks the project and site in this order:

1. `--project` and `--site` on the command line,
2. the `NAVIGATOR_PROJECT` and `NAVIGATOR_SITE` environment variables,
3. whatever `nav project use` (or `nav site use`) made current.

```sh
nav project use acme --site hq        # from now on, work in acme/hq
nav --project globex --site dc1 check # one command somewhere else
nav project use --none                # back to the default project
nav project show                      # where would this command run?
```

`nav project show` is the first thing to run when nav seems to be looking
at the wrong devices:

```
SETTING          VALUE
project          acme
site             hq
selected by      nav project use
inventory        ~/.local/state/navigator/projects/acme/sites/hq/navigator.yaml
data             ~/.local/state/navigator/projects/acme/sites/hq
keyring service  navigator/acme
```

## Changing a site

```sh
nav init --edit            # the current site
nav site edit branch-2     # another site of the current project
nav project edit globex    # a site of another project
```

The editor lets you add, change or remove device types and their logins,
change the sweep ranges, sweep again and review what is new or gone, add
or remove targets, trust host keys, and add or remove sites. It only
rewrites the lines that change, so your comments and hand edits in
`navigator.yaml` survive, and it shows you the diff before it saves
anything to it. If the file changed on disk while the editor was open (by
hand, or by another nav), it saves nothing and tells you; run it again.
Removing a site and changing the project's description or default site
are not part of that save: they apply as soon as you confirm them.

In the TUI, `w` does the same.

## Keyring and host keys per project

- Secrets stored with `nav keyring set` while a project is current go to
  that project's keyring service (`navigator/<project>`). Create the
  project with `--shared-keyring` if you would rather share one set of
  stored passwords across projects.
- Each site keeps its own `known_hosts`. `nav known-hosts import` copies
  the keys you already trust in `~/.ssh/known_hosts` for the site's
  targets; `nav known-hosts add` fetches and asks.

See [Access profiles and credentials](access-and-credentials.md) for more.

## Project policy

A project can forbid things for all of its sites. Today there is one
policy: whether nav may copy its collector helper to the customer's Linux
hosts. Set it in the project's `project.yaml`, which lives at
`<state dir>/projects/<project>/project.yaml`:

```yaml
policy:
  collector_push: deny      # allow (the default) or deny
```

With `deny`, `collector_push: true` in the inventory is ignored for that
customer. See [Containers](containers.md#the-collector).

## Removing things

```sh
nav site remove branch-2       # deletes the site and everything saved in it (not the default site)
nav project remove acme        # deletes the project and all its sites
```

Both warn and ask first; `--yes` skips the question. A project created
with `--dir` keeps that directory, and nav tells you it is still there.
Keyring entries stay until you delete them with `nav keyring delete`.

## Moving the state directory

`--state-dir <path>` or `NAVIGATOR_STATE_DIR` moves everything nav saves.
The defaults are `~/.local/state/navigator` (or `$XDG_STATE_HOME/navigator`)
on macOS and Linux, and `%LocalAppData%\navigator` on Windows.
