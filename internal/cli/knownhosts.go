package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/transport"
)

func newKnownHostsCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "known-hosts",
		Aliases: []string{"hostkeys"},
		Short:   "Trust SSH host keys for the current site (each project site keeps its own known_hosts)",
		Long: `Each project site keeps its own SSH known_hosts file, so two customers
that use the same private addresses never vouch for each other's host
keys, and nav does not read ~/.ssh/known_hosts there. The default project
(no project selected) uses ~/.ssh/known_hosts as before.
defaults.ssh.known_hosts in the inventory, or --known-hosts, picks other
files.

add fetches a host's key (no login), shows its fingerprint and asks
before trusting it; check the fingerprint against the device first.
import copies the keys you already trust in ~/.ssh/known_hosts for the
site's SSH targets.`,
		Example: `  nav known-hosts list
  nav known-hosts import
  nav known-hosts add -g switches
  nav known-hosts add 10.0.10.2 [10.0.10.87]:2222
  nav known-hosts remove 10.0.10.2`,
	}

	sf := &selectFlags{}
	list := &cobra.Command{
		Use:   "list",
		Short: "Show, for each SSH target, whether its host key is trusted and where",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, targets, err := o.selectInventory(sf)
			if err != nil {
				return err
			}
			files := o.knownHostsInUse(inv)
			_, _ = fmt.Fprintf(o.stderr, "known_hosts: %s\n", strings.Join(files, ", "))
			type row struct {
				Target      string `json:"target" yaml:"target"`
				Address     string `json:"address" yaml:"address"`
				Key         string `json:"key,omitempty" yaml:"key,omitempty"`
				Fingerprint string `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
				File        string `json:"file,omitempty" yaml:"file,omitempty"`
			}
			data := []row{}
			var rows [][]string
			for _, t := range sshTargets(inv, targets) {
				addr := sshAddr(inv, t)
				entries, err := transport.KnownHostsEntries(files, addr)
				if err != nil {
					return err
				}
				if len(entries) == 0 {
					data = append(data, row{Target: t.Name, Address: addr})
					rows = append(rows, []string{t.Name, addr, "-", "not trusted", "-"})
				}
				for _, e := range entries {
					r := row{t.Name, addr, e.Key.Type(), ssh.FingerprintSHA256(e.Key), fmt.Sprintf("%s:%d", e.Filename, e.Line)}
					data = append(data, r)
					rows = append(rows, []string{r.Target, r.Address, r.Key, r.Fingerprint, r.File})
				}
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"target", "address", "key", "fingerprint", "file"}, Body: rows, Data: data})
		},
	}
	sf.register(list)

	af := &selectFlags{}
	var yes bool
	add := &cobra.Command{
		Use:   "add [host[:port]...]",
		Short: "Fetch host keys (no login), show their fingerprints and trust them for this site",
		Long: `add connects to each host (the named ones, else the selected SSH
targets), reads the host key it offers without logging in, prints its
fingerprint and asks before writing it to the site's known_hosts. A host
already trusted with the same key is skipped; one with a different key is
refused (nav known-hosts remove it first, once you know why it changed).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			inv, addrs, err := o.knownHostsAddrs(cmd, af, args)
			if err != nil {
				return err
			}
			files := o.knownHostsInUse(inv)
			dest := files[0]
			w, errw := cmd.OutOrStdout(), cmd.ErrOrStderr()
			in := bufio.NewReader(cmd.InOrStdin())
			timeout := inv.Defaults.SSH.ConnectTimeout
			if o.sshConnectTimeout > 0 {
				timeout = o.sshConnectTimeout
			}
			var added int
			var failed bool
			for _, addr := range addrs {
				entries, err := transport.KnownHostsEntries(files, addr)
				if err != nil {
					return err
				}
				// Ask for a key type already on file, so a known host is
				// compared like for like.
				var algos []string
				for _, e := range entries {
					algos = append(algos, e.Key.Type())
				}
				key, err := transport.ScanHostKey(cmd.Context(), addr, timeout, algos...)
				if err != nil {
					_, _ = fmt.Fprintf(errw, "%s: %v\n", addr, err)
					failed = true
					continue
				}
				fp := ssh.FingerprintSHA256(key)
				if known, ok := matchKey(entries, key); ok {
					_, _ = fmt.Fprintf(w, "%s: already trusted (%s %s, %s:%d)\n", addr, key.Type(), fp, known.Filename, known.Line)
					continue
				}
				if sameType, ok := keyOfType(entries, key.Type()); ok {
					_, _ = fmt.Fprintf(errw, "%s: HOST KEY CHANGED: offers %s %s, but %s:%d has %s; not trusted (nav known-hosts remove %s first, once you know why)\n",
						addr, key.Type(), fp, sameType.Filename, sameType.Line, ssh.FingerprintSHA256(sameType.Key), addr)
					failed = true
					continue
				}
				if !yes {
					_, _ = fmt.Fprintf(errw, "%s offers %s %s\ntrust it for %s in %s? [y/N] ", addr, key.Type(), fp, o.scopeLabel(), dest)
					ans, err := in.ReadString('\n')
					if err != nil && !errors.Is(err, io.EOF) {
						return err
					}
					if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
						_, _ = fmt.Fprintf(w, "%s: not trusted\n", addr)
						continue
					}
				}
				if err := transport.AddKnownHost(dest, addr, key); err != nil {
					return err
				}
				added++
				_, _ = fmt.Fprintf(w, "%s: trusted %s %s\n", addr, key.Type(), fp)
			}
			_, _ = fmt.Fprintf(w, "%d host key(s) added to %s\n", added, dest)
			if failed {
				return errChecksFailed
			}
			return nil
		},
	}
	af.register(add)
	add.Flags().BoolVarP(&yes, "yes", "y", false, "trust every fetched key without asking (only on a network you trust)")

	imf := &selectFlags{}
	var from []string
	imp := &cobra.Command{
		Use:   "import",
		Short: "Copy the keys you already trust in ~/.ssh/known_hosts for this site's SSH targets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, targets, err := o.selectInventory(imf)
			if err != nil {
				return err
			}
			files := o.knownHostsInUse(inv)
			dest := files[0]
			src := from
			if len(src) == 0 {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				src = []string{filepath.Join(home, ".ssh", "known_hosts")}
			}
			w := cmd.OutOrStdout()
			var copied int
			for _, t := range sshTargets(inv, targets) {
				addr := sshAddr(inv, t)
				have, err := transport.KnownHostsEntries(files, addr)
				if err != nil {
					return err
				}
				entries, err := transport.KnownHostsEntries(src, addr)
				if err != nil {
					return err
				}
				var fresh []knownKey
				for _, e := range entries {
					if _, ok := matchKey(have, e.Key); !ok {
						fresh = append(fresh, e)
					}
				}
				if len(fresh) == 0 {
					if len(entries) == 0 && len(have) == 0 {
						_, _ = fmt.Fprintf(w, "%s (%s): not in %s; nav known-hosts add %s\n", t.Name, addr, strings.Join(src, ", "), addr)
					}
					continue
				}
				lines, err := transport.KnownHostsLines(fresh)
				if err != nil {
					return err
				}
				if err := transport.AppendKnownHostsLines(dest, lines); err != nil {
					return err
				}
				copied += len(lines)
				for _, e := range fresh {
					_, _ = fmt.Fprintf(w, "%s (%s): imported %s %s\n", t.Name, addr, e.Key.Type(), ssh.FingerprintSHA256(e.Key))
				}
			}
			_, _ = fmt.Fprintf(w, "%d key line(s) copied to %s\n", copied, dest)
			return nil
		},
	}
	imf.register(imp)
	imp.Flags().StringSliceVar(&from, "from", nil, "known_hosts files to copy from (default ~/.ssh/known_hosts)")

	remove := &cobra.Command{
		Use:   "remove <host[:port]>...",
		Short: "Forget a host's keys in this site's known_hosts (after a reinstall, say)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inv, err := o.loadInventory()
			if err != nil {
				return err
			}
			dest := o.knownHostsInUse(inv)[0]
			for _, a := range args {
				addr, err := hostAddr(a, sshPort(inv, inventory.Target{}))
				if err != nil {
					return err
				}
				n, err := transport.RemoveKnownHost(dest, addr)
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: removed %d line(s) from %s\n", addr, n, dest)
			}
			return nil
		},
	}
	cmd.AddCommand(list, add, imp, remove)
	return cmd
}

type knownKey = knownhosts.KnownKey

func matchKey(entries []knownKey, key ssh.PublicKey) (knownKey, bool) {
	for _, e := range entries {
		if string(e.Key.Marshal()) == string(key.Marshal()) {
			return e, true
		}
	}
	return knownKey{}, false
}

func keyOfType(entries []knownKey, typ string) (knownKey, bool) {
	for _, e := range entries {
		if e.Key.Type() == typ {
			return e, true
		}
	}
	return knownKey{}, false
}

// knownHostsInUse is the known_hosts files SSH reads, with the one new keys
// are written to first.
func (o *options) knownHostsInUse(inv *inventory.Inventory) []string {
	files, _ := o.knownHostsFiles(inv)
	if len(files) == 0 {
		home, _ := os.UserHomeDir()
		files = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	return files
}

func (o *options) scopeLabel() string {
	if o.scope == nil {
		return "default"
	}
	return o.scope.Label()
}

// knownHostsAddrs is host:port of each argument, else of each selected SSH
// target.
func (o *options) knownHostsAddrs(cmd *cobra.Command, sf *selectFlags, args []string) (*inventory.Inventory, []string, error) {
	if len(args) > 0 {
		if sf.any(cmd) {
			return nil, nil, errors.New("name hosts or select targets, not both")
		}
		inv, err := o.loadInventory()
		if err != nil {
			inv = &inventory.Inventory{}
		}
		var out []string
		for _, a := range args {
			addr, err := hostAddr(a, sshPort(inv, inventory.Target{}))
			if err != nil {
				return nil, nil, err
			}
			out = append(out, addr)
		}
		return inv, out, nil
	}
	inv, targets, err := o.selectInventory(sf)
	if err != nil {
		return nil, nil, err
	}
	var out []string
	for _, t := range sshTargets(inv, targets) {
		out = append(out, sshAddr(inv, t))
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no SSH targets selected")
	}
	return inv, out, nil
}

func sshTargets(_ *inventory.Inventory, targets []inventory.Target) []inventory.Target {
	var out []inventory.Target
	for _, t := range targets {
		if t.Transport == "ssh" && t.Address != "" {
			out = append(out, t)
		}
	}
	return out
}

func sshPort(inv *inventory.Inventory, t inventory.Target) int {
	switch {
	case t.Port > 0:
		return t.Port
	case inv.Defaults.SSH.Port > 0:
		return inv.Defaults.SSH.Port
	}
	return transport.DefaultSSHPort
}

func sshAddr(inv *inventory.Inventory, t inventory.Target) string {
	return transport.HostPort(t.Address, sshPort(inv, t))
}

// hostAddr reads host, host:port, [v6]:port or [host]:port.
func hostAddr(s string, port int) (string, error) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return "", fmt.Errorf("bad port in %q", s)
		}
		return transport.HostPort(h, n), nil
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if s == "" {
		return "", errors.New("empty host")
	}
	return transport.HostPort(s, port), nil
}
