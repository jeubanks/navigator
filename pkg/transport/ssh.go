package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/jeubanks/navigator/pkg/inventory"
)

// SSH defaults.
const (
	DefaultSSHPort           = 22
	DefaultSSHConnectTimeout = 10 * time.Second
	DefaultSSHKeepAlive      = 30 * time.Second
	DefaultSSHMaxSessions    = 8
)

// ErrHostKey is wrapped by every host key verification failure: an unknown
// host, a changed key or a revoked key.
var ErrHostKey = errors.New("ssh host key verification failed")

// SSHOptions configure how SSH connections are made. The zero value uses
// the user's SSH agent, ~/.ssh/known_hosts and the default identity files.
type SSHOptions struct {
	// KnownHosts lists known_hosts files. Default: ~/.ssh/known_hosts.
	// Files that do not exist are ignored, but at least one must exist.
	KnownHosts []string
	// AgentSocket is the ssh-agent socket. Default: $SSH_AUTH_SOCK, and on
	// Windows the OpenSSH agent pipe \\.\pipe\openssh-ssh-agent.
	AgentSocket string
	// IdentityFiles are tried after the agent when a target has no
	// credentials reference. Default: ~/.ssh/id_ed25519, id_ecdsa, id_rsa.
	// Passphrase-protected keys are skipped; load them into the agent.
	IdentityFiles []string
	// Port is used when a target has no port. Default 22.
	Port int
	// User is used when a target has no user. Default: the current user.
	User string
	// ConnectTimeout bounds TCP connect plus handshake. Default 10s.
	ConnectTimeout time.Duration
	// KeepAlive is the interval between keepalive requests on idle
	// connections; a failed keepalive drops the connection so the next Run
	// redials. Default 30s; negative disables.
	KeepAlive time.Duration
	// MaxSessions caps concurrent sessions per connection. OpenSSH's
	// default MaxSessions is 10. Default 8.
	MaxSessions int
	// Prompt asks the user for the password of user@addr, for targets whose
	// credentials are "password". Nil means there is no one to ask, and
	// those targets fail. The CLI reads the terminal with echo off.
	Prompt func(user, addr string) (string, error)
	// SudoPrompt asks for the sudo password of user@addr, for targets whose
	// become_credentials are "password". Nil means there is no one to ask.
	SudoPrompt func(user, addr string) (string, error)
	// AddHostHint, when set, says how to trust an unknown host's key, in
	// place of the ssh-keyscan line for ~/.ssh/known_hosts.
	AddHostHint func(host, port string) string
	// Keyring looks up the password stored under name, for targets whose
	// credentials are "keyring:<name>". Default: the OS keyring (macOS
	// Keychain, Secret Service on Linux, Windows Credential Manager).
	Keyring func(name string) (string, error)
}

func (o SSHOptions) withDefaults() SSHOptions {
	home, _ := os.UserHomeDir()
	if o.KnownHosts == nil && home != "" {
		o.KnownHosts = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	if o.AgentSocket == "" {
		o.AgentSocket = defaultAgentSocket()
	}
	if o.IdentityFiles == nil && home != "" {
		for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			o.IdentityFiles = append(o.IdentityFiles, filepath.Join(home, ".ssh", n))
		}
	}
	if o.User == "" {
		if u, err := user.Current(); err == nil {
			o.User = u.Username
		} else {
			o.User = os.Getenv("USER")
		}
	}
	if o.Port <= 0 {
		o.Port = DefaultSSHPort
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = DefaultSSHConnectTimeout
	}
	if o.KeepAlive == 0 {
		o.KeepAlive = DefaultSSHKeepAlive
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = DefaultSSHMaxSessions
	}
	if o.Keyring == nil {
		o.Keyring = KeyringGet
	}
	return o
}

// SSH dials SSH transports and keeps one connection per user, address and
// credentials reference, so fan-out across modules, commands and repeated
// runs reuses connections instead of handshaking again. Close it when done.
type SSH struct {
	opts SSHOptions

	mu     sync.Mutex
	conns  map[string]*sshConn
	closed bool

	// secretMu serialises password prompts and keyring lookups, and guards
	// secrets: passwords held in memory for this pool's lifetime so that a
	// redial does not prompt again.
	secretMu sync.Mutex
	secrets  map[string]string
}

// NewSSH returns an SSH connection pool.
func NewSSH(opts SSHOptions) *SSH {
	return &SSH{opts: opts.withDefaults(), conns: map[string]*sshConn{}, secrets: map[string]string{}}
}

// PreparePasswords resolves the passwords of every SSH target in targets
// whose credentials are "password" or "keyring:<name>", prompting once per
// user and address, in order. Call it before a concurrent run so prompts are
// not interleaved and do not count against connect or run timeouts. Targets
// it skips are resolved on first dial instead.
func (s *SSH) PreparePasswords(targets []inventory.Target) error {
	for _, t := range targets {
		if t.Transport != "ssh" {
			continue
		}
		spec, err := s.spec(t)
		if err != nil {
			return err
		}
		if isPasswordRef(t.Credentials) {
			if _, err := s.secret(spec); err != nil {
				return fmt.Errorf("%s: %w", t.Name, err)
			}
		}
		if t.BecomeCredentials != "" {
			if err := validBecomeRef(t.BecomeCredentials); err != nil {
				return fmt.Errorf("%s: %w", t.Name, err)
			}
			if _, err := s.sudoSecret(spec, t.BecomeCredentials); err != nil {
				return fmt.Errorf("%s: %w", t.Name, err)
			}
		}
	}
	return nil
}

// DialSSH opens a standalone SSH transport with default options. Its Close
// closes the connection. Prefer an SSH pool when dialling many targets.
func DialSSH(ctx context.Context, t inventory.Target) (Transport, error) {
	p := NewSSH(SSHOptions{})
	tr, err := p.Dial(ctx, t)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return ownedSSH{tr.(*sshTransport), p}, nil
}

type ownedSSH struct {
	*sshTransport
	pool *SSH
}

func (o ownedSSH) Close() error { return o.pool.Close() }

// Dial returns a transport for t, connecting now (or reusing a live
// connection) so that auth and host key errors surface here.
func (s *SSH) Dial(ctx context.Context, t inventory.Target) (Transport, error) {
	spec, err := s.spec(t)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("%s: ssh: pool closed", t.Name)
	}
	c, ok := s.conns[spec.key()]
	if !ok {
		c = &sshConn{pool: s, spec: spec, sem: make(chan struct{}, s.opts.MaxSessions), sudo: map[string]*sudoState{}}
		s.conns[spec.key()] = c
	}
	s.mu.Unlock()

	if _, err := c.client(ctx); err != nil {
		return nil, fmt.Errorf("%s: %w", t.Name, err)
	}
	if err := validBecomeRef(t.BecomeCredentials); err != nil {
		return nil, fmt.Errorf("%s: %w", t.Name, err)
	}
	return &sshTransport{conn: c, name: t.Name, become: t.BecomeCredentials}, nil
}

// Close closes every pooled connection. Transports from this pool stop
// working.
func (s *SSH) Close() error {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = map[string]*sshConn{}
	s.mu.Unlock()
	var errs []error
	for _, c := range conns {
		if err := c.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type sshSpec struct {
	user, addr, creds string
}

func (p sshSpec) key() string { return p.user + "@" + p.addr + "|" + p.creds }

func (s *SSH) spec(t inventory.Target) (sshSpec, error) {
	if t.Address == "" {
		return sshSpec{}, fmt.Errorf("%s: ssh: target has no address", t.Name)
	}
	port := t.Port
	if port == 0 {
		port = s.opts.Port
	}
	u := t.User
	if u == "" {
		u = s.opts.User
	}
	if u == "" {
		return sshSpec{}, fmt.Errorf("%s: ssh: no user set and current user unknown", t.Name)
	}
	return sshSpec{user: u, addr: net.JoinHostPort(t.Address, strconv.Itoa(port)), creds: t.Credentials}, nil
}

// sshConn is one pooled connection. It redials lazily after the connection
// drops.
type sshConn struct {
	pool *SSH
	spec sshSpec
	sem  chan struct{}

	// sudo tracks sudo password validation per become reference.
	sudoMu sync.Mutex
	sudo   map[string]*sudoState

	mu sync.Mutex
	c  *ssh.Client
}

func (c *sshConn) client(ctx context.Context) (*ssh.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c != nil {
		return c.c, nil
	}
	cl, err := c.pool.connect(ctx, c.spec)
	if err != nil {
		return nil, err
	}
	c.c = cl
	go func() {
		_ = cl.Wait()
		c.drop(cl)
	}()
	if ka := c.pool.opts.KeepAlive; ka > 0 {
		go keepAlive(cl, ka)
	}
	return cl, nil
}

// drop forgets cl if it is still the current client.
func (c *sshConn) drop(cl *ssh.Client) {
	c.mu.Lock()
	if c.c == cl {
		c.c = nil
	}
	c.mu.Unlock()
	_ = cl.Close()
}

func (c *sshConn) close() error {
	c.mu.Lock()
	cl := c.c
	c.c = nil
	c.mu.Unlock()
	if cl == nil {
		return nil
	}
	if err := cl.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func keepAlive(cl *ssh.Client, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	done := make(chan struct{})
	go func() { _ = cl.Wait(); close(done) }()
	for {
		select {
		case <-done:
			return
		case <-tk.C:
			if _, _, err := cl.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				_ = cl.Close()
				return
			}
		}
	}
}

func (s *SSH) connect(ctx context.Context, p sshSpec) (*ssh.Client, error) {
	hostKeys, algos, err := s.hostKeyCallback(p.addr)
	if err != nil {
		return nil, err
	}
	auth, cleanup, err := s.auth(p)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	cfg := &ssh.ClientConfig{
		User:              p.user,
		Auth:              auth,
		HostKeyCallback:   hostKeys,
		HostKeyAlgorithms: algos,
		Timeout:           s.opts.ConnectTimeout,
	}

	deadline := time.Now().Add(s.opts.ConnectTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	d := net.Dialer{Deadline: deadline}
	conn, err := d.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, fmt.Errorf("ssh: dial %s: %w", p.addr, err)
	}
	// Bound the handshake by the same deadline, and abort it if ctx ends.
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	cc, chans, reqs, err := ssh.NewClientConn(conn, p.addr, cfg)
	stopped := stop()
	if err != nil {
		_ = conn.Close()
		if !stopped && ctx.Err() != nil {
			return nil, fmt.Errorf("ssh: handshake with %s: %w", p.addr, ctx.Err())
		}
		if isPasswordRef(p.creds) && strings.Contains(err.Error(), "unable to authenticate") {
			// Forget a rejected password so a later dial asks again.
			s.forgetSecret(p)
			if strings.Contains(err.Error(), "attempted methods [none]") {
				// The password was never sent: the server listed neither
				// password nor keyboard-interactive for this user.
				return nil, fmt.Errorf("ssh: %s@%s: %w: the server offers no password login for this user (RouterOS turns it off once the user has an SSH key; use the key instead) (%w)", p.user, p.addr, ErrAuth, err)
			}
			return nil, fmt.Errorf("ssh: %s@%s: %w: password rejected, or the server does not allow password or keyboard-interactive auth (%w)", p.user, p.addr, ErrAuth, err)
		}
		return nil, fmt.Errorf("ssh: handshake with %s: %w", p.addr, err)
	}
	if !stopped {
		_ = cc.Close()
		return nil, fmt.Errorf("ssh: handshake with %s: %w", p.addr, ctx.Err())
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

// auth resolves a credentials reference into auth methods. Keys come from
// the SSH agent or key files; passwords come from a prompt or the OS
// keyring. Secrets never come from inventory.
func (s *SSH) auth(p sshSpec) ([]ssh.AuthMethod, func(), error) {
	noop := func() {}
	ref := p.creds
	scheme, arg, _ := strings.Cut(ref, ":")
	switch {
	case ref == "":
		ag, closeAgent := s.agent()
		signers := func() ([]ssh.Signer, error) {
			var out []ssh.Signer
			if ag != nil {
				if ss, err := ag.Signers(); err == nil {
					out = append(out, ss...)
				}
			}
			for _, f := range s.opts.IdentityFiles {
				if sg, err := loadKey(f); err == nil {
					out = append(out, sg)
				}
			}
			if len(out) == 0 {
				return nil, errors.New("no keys in ssh-agent and no usable identity files")
			}
			return out, nil
		}
		return []ssh.AuthMethod{ssh.PublicKeysCallback(signers)}, closeAgent, nil
	case ref == "agent":
		ag, closeAgent := s.agent()
		if ag == nil {
			return nil, noop, fmt.Errorf("ssh: credentials \"agent\": no ssh-agent reachable at %q (set SSH_AUTH_SOCK or start the agent)", s.opts.AgentSocket)
		}
		return []ssh.AuthMethod{ssh.PublicKeysCallback(ag.Signers)}, closeAgent, nil
	case scheme == "file" && arg != "":
		sg, err := loadKey(arg)
		if err != nil {
			return nil, noop, fmt.Errorf("ssh: credentials %q: %w", ref, err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(sg)}, noop, nil
	case isPasswordRef(ref):
		pw, err := s.secret(p)
		if err != nil {
			return nil, noop, err
		}
		return passwordMethods(pw), noop, nil
	default:
		return nil, noop, fmt.Errorf("ssh: credentials %q: %w (use the agent, file:<key path>, password or keyring:<name>)", ref, ErrUnsupported)
	}
}

// ErrAuth is wrapped when a server rejects a password, or a password cannot
// be obtained.
var ErrAuth = errors.New("ssh authentication failed")

// isPasswordRef reports whether ref names password credentials.
func isPasswordRef(ref string) bool {
	scheme, arg, _ := strings.Cut(ref, ":")
	return ref == "password" || (scheme == "keyring" && arg != "")
}

// secret returns the login password for p, prompting or reading the
// keyring on first use and caching it in memory for the pool's lifetime.
func (s *SSH) secret(p sshSpec) (string, error) {
	return s.secretWith(p, func() (string, error) {
		if name, ok := strings.CutPrefix(p.creds, "keyring:"); ok {
			v, err := s.opts.Keyring(name)
			if err != nil {
				return "", fmt.Errorf("ssh: credentials %q: %w", p.creds, err)
			}
			return v, nil
		}
		if s.opts.Prompt == nil {
			return "", fmt.Errorf("ssh: credentials \"password\" for %s@%s: %w: no terminal to prompt on; store it with nav keyring set <name> and use keyring:<name>", p.user, p.addr, ErrAuth)
		}
		v, err := s.opts.Prompt(p.user, p.addr)
		if err != nil {
			return "", fmt.Errorf("ssh: password for %s@%s: %w", p.user, p.addr, err)
		}
		return v, nil
	})
}

// secretWith returns the secret cached under p's key, or fetches and
// caches it. Fetches are serialised so prompts never interleave.
func (s *SSH) secretWith(p sshSpec, fetch func() (string, error)) (string, error) {
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	if pw, ok := s.secrets[p.key()]; ok {
		return pw, nil
	}
	pw, err := fetch()
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", fmt.Errorf("ssh: %s for %s@%s: %w: empty password", p.creds, p.user, p.addr, ErrAuth)
	}
	s.secrets[p.key()] = pw
	return pw, nil
}

func (s *SSH) forgetSecret(p sshSpec) {
	s.secretMu.Lock()
	delete(s.secrets, p.key())
	s.secretMu.Unlock()
}

// passwordMethods offers pw through the password method and through
// keyboard-interactive, which PAM-backed servers often use instead. Only
// echo-off questions are answered, so the password is never sent in reply
// to a visible prompt such as a username or a one-time code request.
func passwordMethods(pw string) []ssh.AuthMethod {
	answered := false
	ki := func(_, _ string, questions []string, echos []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i := range questions {
			if echos[i] {
				return nil, fmt.Errorf("server asked %q, which nav cannot answer", questions[i])
			}
			if answered {
				// A second password round means the first was wrong.
				return nil, errors.New("password rejected")
			}
			answers[i] = pw
		}
		if len(questions) > 0 {
			answered = true
		}
		return answers, nil
	}
	return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(ki)}
}

func (s *SSH) agent() (agent.ExtendedAgent, func()) {
	if s.opts.AgentSocket == "" {
		return nil, func() {}
	}
	c, err := dialAgent(s.opts.AgentSocket)
	if err != nil {
		return nil, func() {}
	}
	return agent.NewClient(c), func() { _ = c.Close() }
}

func loadKey(path string) (ssh.Signer, error) {
	path = expandHome(path)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sg, err := ssh.ParsePrivateKey(b)
	var ppErr *ssh.PassphraseMissingError
	if errors.As(err, &ppErr) {
		return nil, fmt.Errorf("%s is passphrase-protected; add it to ssh-agent instead", path)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return sg, nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// hostKeyCallback verifies host keys against known_hosts and returns the
// key algorithms known for addr, so the server offers a key we can check.
func (s *SSH) hostKeyCallback(addr string) (ssh.HostKeyCallback, []string, error) {
	var files []string
	for _, f := range s.opts.KnownHosts {
		f = expandHome(f)
		if _, err := os.Stat(f); err == nil {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("%w: no known_hosts file found (looked in %s)", ErrHostKey, strings.Join(s.opts.KnownHosts, ", "))
	}
	cb, err := knownhosts.New(files...)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh: read known_hosts: %w", err)
	}
	verify := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(hostname, remote, key)
		var ke *knownhosts.KeyError
		var re *knownhosts.RevokedError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &re):
			return fmt.Errorf("%w: host key for %s is revoked", ErrHostKey, hostname)
		case errors.As(err, &ke) && len(ke.Want) == 0:
			host, port, _ := net.SplitHostPort(hostname)
			hint := fmt.Sprintf("add it with: ssh-keyscan -p %s %s >> ~/.ssh/known_hosts", port, host)
			if s.opts.AddHostHint != nil {
				hint = s.opts.AddHostHint(host, port)
			}
			return fmt.Errorf("%w: %s is not in known_hosts (%s key %s); verify it, then %s",
				ErrHostKey, hostname, key.Type(), ssh.FingerprintSHA256(key), hint)
		case errors.As(err, &ke):
			return fmt.Errorf("%w: HOST KEY MISMATCH for %s: got %s key %s, known_hosts has %s:%d; the host was reinstalled or someone is intercepting the connection",
				ErrHostKey, hostname, key.Type(), ssh.FingerprintSHA256(key), ke.Want[0].Filename, ke.Want[0].Line)
		default:
			return fmt.Errorf("%w: %w", ErrHostKey, err)
		}
	}
	return verify, knownAlgorithms(cb, addr), nil
}

// knownAlgorithms asks the known_hosts callback which key types it holds for
// addr by offering a key that can never match.
func knownAlgorithms(cb ssh.HostKeyCallback, addr string) []string {
	host, _, _ := net.SplitHostPort(addr)
	remote := &net.TCPAddr{IP: net.ParseIP(host)}
	if remote.IP == nil {
		remote.IP = net.IPv4zero
	}
	var ke *knownhosts.KeyError
	if err := cb(addr, remote, probeKey{}); !errors.As(err, &ke) {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(a ...string) {
		for _, x := range a {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	for _, k := range ke.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		default:
			add(t)
		}
	}
	return out
}

type probeKey struct{}

func (probeKey) Type() string                        { return "navigator-probe" }
func (probeKey) Marshal() []byte                     { return []byte("navigator-probe") }
func (probeKey) Verify([]byte, *ssh.Signature) error { return errors.New("probe key") }

// sshTransport runs commands as separate sessions on a pooled connection.
type sshTransport struct {
	conn   *sshConn
	name   string
	become string
}

// Run implements Transport. Commands run through the remote user's shell.
// If ctx ends first the remote command is signalled and ctx.Err returned.
func (t *sshTransport) Run(ctx context.Context, cmd string) (Result, error) {
	return t.run(ctx, cmd, "")
}

// run executes cmd with stdin as its standard input (closed when empty).
func (t *sshTransport) run(ctx context.Context, cmd, stdin string) (Result, error) {
	res, err := t.runOnce(ctx, cmd, stdin)
	var missing *ssh.ExitMissingError
	if stdin == "" && Retryable(ctx) && errors.As(err, &missing) && ctx.Err() == nil {
		// The session closed without an exit status: sshd tore it down
		// (seen once on a Rocky host with three modules reading at
		// once), so the command's output cannot be trusted. Run it again
		// once. Commands with stdin (sudo passwords, uploads) and
		// commands marked WithoutRetry (the root collector script, which
		// "sudo -n" runs without stdin) are not repeated.
		res, err = t.runOnce(ctx, cmd, stdin)
	}
	return res, err
}

func (t *sshTransport) runOnce(ctx context.Context, cmd, stdin string) (Result, error) {
	select {
	case t.conn.sem <- struct{}{}:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	defer func() { <-t.conn.sem }()

	sess, err := t.session(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", t.name, err)
	}
	defer func() { _ = sess.Close() }()

	oc := newOutputCap(ctx)
	out, errb := &oc.stdout, &oc.err
	sess.Stdout, sess.Stderr = out, errb
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()

	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		<-done //nolint:errcheck // wait for Run to return; its error is the kill's
		return Result{Stdout: out.String(), Stderr: errb.String(), ExitCode: -1}, ctx.Err()
	case <-oc.over:
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		<-done //nolint:errcheck // wait for Run to return; its error is the kill's
		return Result{Stdout: out.String(), Stderr: errb.String(), ExitCode: -1}, fmt.Errorf("%s: %w", t.name, oc.error())
	}
	if oc.exceeded() {
		// Run finished just as the limit was passed: the output is cut.
		return Result{Stdout: out.String(), Stderr: errb.String(), ExitCode: -1}, fmt.Errorf("%s: %w", t.name, oc.error())
	}

	res := Result{Stdout: out.String(), Stderr: errb.String()}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitStatus()
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("%s: ssh: %w", t.name, err)
	}
	return res, nil
}

// session opens a session, redialling once if the pooled connection died.
func (t *sshTransport) session(ctx context.Context) (*ssh.Session, error) {
	for attempt := 0; ; attempt++ {
		cl, err := t.conn.client(ctx)
		if err != nil {
			return nil, err
		}
		sess, err := cl.NewSession()
		if err == nil {
			return sess, nil
		}
		t.conn.drop(cl)
		if attempt > 0 || ctx.Err() != nil {
			return nil, fmt.Errorf("ssh: open session: %w", err)
		}
	}
}

// Close implements Transport. The connection stays in the pool until the
// pool is closed.
func (t *sshTransport) Close() error { return nil }
