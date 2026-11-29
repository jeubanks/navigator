package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/snmp"
)

// readPassword shows prompt on w and reads a line from the terminal with
// echo off. A variable so tests can answer prompts.
var readPassword = func(w io.Writer, prompt string) (string, error) {
	fd := int(os.Stdin.Fd()) //nolint:gosec // file descriptors fit in int
	if !term.IsTerminal(fd) {
		return "", errors.New("stdin is not a terminal")
	}
	_, _ = fmt.Fprint(w, prompt)
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(w)
	return string(b), err
}

// askPassword asks for a password: on the terminal, or through the TUI
// when it runs.
func (o *options) askPassword(prompt string) (string, error) {
	if o.prompt != nil {
		return o.prompt(prompt)
	}
	return readPassword(o.stderr, prompt)
}

// sshPrompt asks for the password of user@addr.
func (o *options) sshPrompt(user, addr string) (string, error) {
	return o.askPassword(fmt.Sprintf("%s@%s's password: ", user, addr))
}

// sudoPrompt asks for the sudo password of user@addr.
func (o *options) sudoPrompt(user, addr string) (string, error) {
	return o.askPassword(fmt.Sprintf("[sudo] password for %s@%s: ", user, addr))
}

// secrets resolves non-SSH credential references for a run, prompting
// for "password".
func (o *options) secrets() *transport.Secrets {
	return &transport.Secrets{
		Prompt:  func(label string) (string, error) { return o.askPassword(label + ": ") },
		Keyring: keyringGet,
	}
}

// prepareSNMP resolves every SNMP target's community or v3 passwords
// before the concurrent run, so prompts come one at a time and do not
// count against timeouts.
func prepareSNMP(targets []inventory.Target, s *transport.Secrets) error {
	for _, t := range targets {
		if t.Transport != "snmp" {
			continue
		}
		refs, err := snmp.Secrets(t)
		if err != nil {
			return err
		}
		for _, r := range refs {
			if _, err := s.Resolve(r.Ref, r.Label); err != nil {
				return err
			}
		}
	}
	return nil
}

// askBecomePass makes every SSH target prompt for its sudo password, for
// --ask-become-pass.
func askBecomePass(targets []inventory.Target) {
	for i := range targets {
		if targets[i].Transport == "ssh" {
			targets[i].BecomeCredentials = "password"
		}
	}
}

// askPass switches every SSH target to password auth, for --ask-pass.
func askPass(targets []inventory.Target) {
	for i := range targets {
		if targets[i].Transport == "ssh" {
			targets[i].Credentials = "password"
		}
	}
}

// Keyring access, as variables so tests can avoid the real OS keyring.
var (
	keyringGet    = transport.KeyringGet
	keyringSet    = transport.KeyringSet
	keyringDelete = transport.KeyringDelete
)

func newKeyringCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keyring",
		Short: "Store passwords and SNMP communities in the OS keyring for keyring:<name> credentials",
		Long: `Store secrets in the OS keyring (macOS Keychain, Secret Service on
Linux, Windows Credential Manager) under the service "navigator" ("navigator/<project>" in a project, so
customers never share stored passwords): SSH and
API passwords, SNMP communities, and SNMPv3 auth and privacy passwords. A
target with credentials: keyring:<name> then uses that secret, so it never
has to appear in the inventory.`,
	}
	var fromStdin bool
	set := &cobra.Command{
		Use:   "set <name>",
		Short: "Prompt for a password and store it under name",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			var pw string
			if fromStdin {
				b, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 64<<10))
				if err != nil {
					return err
				}
				pw = trimNewline(string(b))
			} else {
				p1, err := readPassword(o.stderr, fmt.Sprintf("Password for keyring:%s: ", name))
				if err != nil {
					return fmt.Errorf("read password: %w (use --stdin to pipe it in)", err)
				}
				p2, err := readPassword(o.stderr, "Again: ")
				if err != nil {
					return fmt.Errorf("read password: %w", err)
				}
				if p1 != p2 {
					return errors.New("passwords do not match")
				}
				pw = p1
			}
			if pw == "" {
				return errors.New("empty password")
			}
			if err := keyringSet(name, pw); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "stored keyring:%s%s\n", name, keyringScopeNote())
			return nil
		},
	}
	set.Flags().BoolVar(&fromStdin, "stdin", false, "read the password from stdin instead of prompting")
	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Remove the password stored under name",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := keyringDelete(args[0]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted keyring:%s%s\n", args[0], keyringScopeNote())
			return nil
		},
	}
	cmd.AddCommand(set, del)
	return cmd
}

// keyringScopeNote names the keyring service when a project has its own.
func keyringScopeNote() string {
	if s := transport.CurrentKeyringService(); s != transport.KeyringService {
		return " (service " + s + ")"
	}
	return ""
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
