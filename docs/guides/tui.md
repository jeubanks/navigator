# The terminal UI

```sh
nav tui
nav tui -g lab
nav tui --network storage
```

`nav tui` puts the inventory, facts, checks, the map and drift on one
full-screen view. It only reads: collecting and checking are the same
read-only operations as `nav collect` and `nav check`, and the map and
drift views use what is saved.

The bottom line always shows the `nav` command that would show the same
thing, so the TUI doubles as a way to learn the CLI.

## Views

Switch with `1` to `5` or `tab` / `shift+tab`.

| Key | View | What it shows |
|-----|------|---------------|
| `1` | Inventory | Targets, with every effective setting and where it came from. |
| `2` | Facts | What `collect` read from the selected target. |
| `3` | Checks | Check results, filterable by status and target. |
| `4` | Map | The latest saved map as a tree, a link list or its findings. |
| `5` | Drift | Baselines, and what changed since each one. |

## Keys

| Key | Does |
|-----|------|
| `j` / `k`, arrows | move |
| `pgup` / `pgdown`, `g` / `G` | jump |
| `enter`, `→` | scroll the detail pane; `←` or `esc` goes back |
| `/` | filter targets: words match name, address, kind, platform, transport or group; `key=value` matches labels |
| `c` / `C` | collect facts from the selected target / every listed target |
| `r` / `R` | run checks on the selected target / every listed target |
| `esc` | cancel a running collect or check, or clear the filter |
| `w` | set up or change this site (`nav init --edit`); the TUI closes and comes back when you are done |
| `?` | help |
| `q`, `ctrl+c` | quit |

In particular views:

| View | Key | Does |
|------|-----|------|
| Facts | `f` | filter keys and values |
| Checks | `s` | cycle the status filter: all, warn+fail, fail |
| Checks | `t` | only the selected target |
| Map | `v` | tree, links, findings |
| Map | `n` | next saved network |
| Map | `H` | list hosts one by one |
| Map | `u` | reload the saved map |
| Drift | `enter` | compare the baseline with the saved runs |
| Drift | `d` | compare the baseline with the devices now (read-only) |
| Drift | `u` | reload the baselines |

## Passwords

Password and sudo prompts appear inside the TUI. `-k` (SSH passwords) and
`-K` (sudo passwords) work as on the CLI. One known limit: with `-k`, the
TUI asks for the SSH password again on each collect or check. Use the
keyring (`credentials: keyring:<name>`) to avoid that.

## Options

The usual selection flags (`-t`, `-g`, `-l`, `--kind`) narrow the targets
listed; `-m` limits every collect and check to some modules;
`--network` picks the saved map shown first; `--ascii` draws the map tree
with plain ASCII for terminals that mangle box-drawing characters.
