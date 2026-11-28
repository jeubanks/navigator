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

// sshPrompt asks for the password of user@addr on the terminal.
func (o *options) sshPrompt(user, addr string) (string, error) {
	return readPassword(o.stderr, fmt.Sprintf("%s@%s's password: ", user, addr))
}

// sudoPrompt asks for the sudo password of user@addr on the terminal.
func (o *options) sudoPrompt(user, addr string) (string, error) {
	return readPassword(o.stderr, fmt.Sprintf("[sudo] password for %s@%s: ", user, addr))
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
	keyringSet    = transport.KeyringSet
	keyringDelete = transport.KeyringDelete
)

func newKeyringCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keyring",
		Short: "Store SSH passwords in the OS keyring for keyring:<name> credentials",
		Long: `Store SSH passwords in the OS keyring (macOS Keychain, Secret Service on
Linux, Windows Credential Manager) under the service "navigator". A target
with credentials: keyring:<name> then logs in with that password, so it
never has to appear in the inventory.`,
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "stored keyring:%s\n", name)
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted keyring:%s\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(set, del)
	return cmd
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
