package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Privileged is implemented by transports that can run a command as root
// through sudo, supplying a sudo password when the target has one.
type Privileged interface {
	RunPrivileged(ctx context.Context, cmd string) (Result, error)
}

// ErrSudo is wrapped when sudo refuses to run a command: a wrong or missing
// password, no sudo rights, or a sudoers policy nav cannot satisfy.
var ErrSudo = errors.New("sudo failed")

// sudoPrompt is the prompt nav asks sudo to print. It is unusual enough
// to strip from stderr and to recognise a second password request by.
const sudoPrompt = "[nav-sudo-password]"

// validBecomeRef checks a become_credentials reference.
func validBecomeRef(ref string) error {
	if ref == "" || ref == "password" || ref == "ssh" {
		return nil
	}
	if name, ok := strings.CutPrefix(ref, "keyring:"); ok && name != "" {
		return nil
	}
	return fmt.Errorf("become_credentials %q: %w (use password, keyring:<name> or ssh)", ref, ErrUnsupported)
}

// sudoSecret returns the sudo password for p and the become reference ref,
// prompting or reading the keyring on first use. "ssh" reuses the SSH login
// password, which must itself come from a prompt or the keyring.
func (s *SSH) sudoSecret(p sshSpec, ref string) (string, error) {
	switch ref {
	case "ssh":
		if !isPasswordRef(p.creds) {
			return "", fmt.Errorf("ssh: become_credentials \"ssh\" reuses the login password, but %s@%s logs in with %s: %w", p.user, p.addr, credsLabel(p.creds), ErrSudo)
		}
		return s.secret(p)
	case "password":
		bp := p
		bp.creds = "sudo:password"
		return s.secretWith(bp, func() (string, error) {
			if s.opts.SudoPrompt == nil {
				return "", fmt.Errorf("ssh: sudo password for %s@%s: %w: no terminal to prompt on; store it with nav keyring set <name> and use become_credentials: keyring:<name>", p.user, p.addr, ErrSudo)
			}
			return s.opts.SudoPrompt(p.user, p.addr)
		})
	default: // keyring:<name>
		bp := p
		bp.creds = "sudo:" + ref
		return s.secretWith(bp, func() (string, error) {
			name := strings.TrimPrefix(ref, "keyring:")
			v, err := s.opts.Keyring(name)
			if err != nil {
				return "", fmt.Errorf("ssh: become_credentials %q: %w", ref, err)
			}
			return v, nil
		})
	}
}

func credsLabel(ref string) string {
	if ref == "" {
		return "keys"
	}
	return ref
}

// sudoState remembers whether sudo accepted the password on a connection,
// so a wrong password is tried once, not once per command: PAM faillock
// on RHEL locks the account after a few failures.
type sudoState struct {
	ok  bool
	err error
}

// RunPrivileged implements Privileged. Without become credentials it runs
// "sudo -n", which fails instead of prompting when sudo wants a password.
// With them, the first call validates the password with "sudo -S -v" while
// other calls wait; then each command runs under "sudo -S" with the
// password on stdin and its own stdin redirected from /dev/null, so the
// password reaches only sudo. The password never appears in a command
// line, a result or an error.
func (t *sshTransport) RunPrivileged(ctx context.Context, cmd string) (Result, error) {
	if t.become == "" {
		return t.Run(ctx, "sudo -n "+cmd)
	}
	pw, err := t.conn.pool.sudoSecret(t.conn.spec, t.become)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", t.name, err)
	}
	if err := t.validateSudo(ctx, pw); err != nil {
		return Result{}, fmt.Errorf("%s: %w", t.name, err)
	}
	res, err := t.run(ctx, sudoCommand(cmd), pw+"\n")
	if err != nil {
		return res, err
	}
	stripped, prompted := stripSudoPrompt(res.Stderr)
	res.Stderr = stripped
	if prompted && res.ExitCode != 0 {
		if serr := sudoError(t.conn.spec, stripped); serr != nil {
			return Result{Stderr: stripped, ExitCode: res.ExitCode}, fmt.Errorf("%s: %w", t.name, serr)
		}
	}
	return res, nil
}

func (t *sshTransport) validateSudo(ctx context.Context, pw string) error {
	c := t.conn
	c.sudoMu.Lock()
	defer c.sudoMu.Unlock()
	st := c.sudo[t.become]
	if st == nil {
		st = &sudoState{}
		c.sudo[t.become] = st
	}
	if st.ok {
		return nil
	}
	if st.err != nil {
		return st.err
	}
	res, err := t.run(ctx, "sudo -S -p '"+sudoPrompt+"' -v", pw+"\n")
	if err != nil {
		return err // timeouts and transport errors may be retried
	}
	if res.ExitCode == 0 {
		st.ok = true
		return nil
	}
	stderr, _ := stripSudoPrompt(res.Stderr)
	st.err = sudoError(c.spec, stderr)
	if st.err == nil {
		st.err = fmt.Errorf("ssh: sudo -v on %s@%s exited %d: %s: %w", c.spec.user, c.spec.addr, res.ExitCode, strings.TrimSpace(stderr), ErrSudo)
	}
	if isPasswordRejected(stderr) {
		// Ask again on a later run rather than reuse a wrong password.
		c.pool.forgetSudoSecret(c.spec, t.become)
	}
	return st.err
}

// sudoCommand runs cmd through sh as root with stdin from /dev/null, after
// sudo has read the password from stdin.
func sudoCommand(cmd string) string {
	return "sudo -S -p '" + sudoPrompt + "' -- sh -c " + shellQuote("exec </dev/null; "+cmd)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func stripSudoPrompt(stderr string) (string, bool) {
	if !strings.Contains(stderr, sudoPrompt) {
		return stderr, false
	}
	return strings.ReplaceAll(stderr, sudoPrompt, ""), true
}

func isPasswordRejected(stderr string) bool {
	return strings.Contains(stderr, "incorrect password") || strings.Contains(stderr, "Sorry, try again")
}

// sudoError turns sudo's complaints into an error, or nil when stderr does
// not look like sudo refusing.
func sudoError(p sshSpec, stderr string) error {
	who := p.user + "@" + p.addr
	switch {
	case isPasswordRejected(stderr):
		return fmt.Errorf("ssh: %w: sudo password rejected for %s", ErrSudo, who)
	case strings.Contains(stderr, "must have a tty"):
		return fmt.Errorf("ssh: %w: sudoers on %s requires a tty (Defaults requiretty); allow %s without one", ErrSudo, who, p.user)
	case strings.Contains(stderr, "is not in the sudoers file"), strings.Contains(stderr, "is not allowed to run sudo"),
		strings.Contains(stderr, "may not run sudo"):
		return fmt.Errorf("ssh: %w: %s has no sudo rights", ErrSudo, who)
	case strings.Contains(stderr, "no password was provided"), strings.Contains(stderr, "a password is required"):
		return fmt.Errorf("ssh: %w: sudo on %s wants a password nav did not have", ErrSudo, who)
	}
	return nil
}

func (s *SSH) forgetSudoSecret(p sshSpec, ref string) {
	if ref == "ssh" {
		return // the login password worked for SSH; keep it
	}
	bp := p
	bp.creds = "sudo:" + ref
	s.forgetSecret(bp)
}
