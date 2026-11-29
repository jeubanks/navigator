package transport

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// fixture is a test server, a trusted client key and a pool wired to both.
type sshFixture struct {
	srv     *sshtest.Server
	key     sshtest.Key
	keyPath string
	opts    SSHOptions
	target  inventory.Target
}

func newSSHFixture(t *testing.T, h sshtest.Handler) *sshFixture {
	t.Helper()
	return newSSHFixtureWith(t, h, sshtest.Options{})
}

// newSSHFixtureWith is newSSHFixture with server options; the fixture's
// key is added to o.AuthorizedKeys.
func newSSHFixtureWith(t *testing.T, h sshtest.Handler, o sshtest.Options) *sshFixture {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	o.AuthorizedKeys = append(o.AuthorizedKeys, key.Signer.PublicKey())
	srv := sshtest.NewServerWithOptions(t, h, o)
	f := &sshFixture{
		srv:     srv,
		key:     key,
		keyPath: key.WriteFile(t, dir, "id_ed25519"),
		target: inventory.Target{
			Name: "web-1", Kind: inventory.KindHost, Platform: "linux", Transport: "ssh",
			Address: srv.Host, Port: srv.Port, User: "ops",
		},
	}
	f.target.Credentials = "file:" + f.keyPath
	f.opts = SSHOptions{
		KnownHosts:     []string{srv.WriteKnownHosts(t, dir)},
		AgentSocket:    filepath.Join(dir, "no-agent"),
		IdentityFiles:  []string{},
		ConnectTimeout: 2 * time.Second,
	}
	return f
}

func (f *sshFixture) pool(t *testing.T) *SSH {
	t.Helper()
	p := NewSSH(f.opts)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func echoHandler(_ context.Context, cmd string, stdout, stderr io.Writer) int {
	switch cmd {
	case "fail":
		_, _ = io.WriteString(stderr, "boom\n")
		return 3
	default:
		_, _ = io.WriteString(stdout, "ran: "+cmd+"\n")
		return 0
	}
}

func TestSSHRunWithKeyFile(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	ctx := context.Background()
	tr, err := f.pool(t).Dial(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Run(ctx, "uname -srm")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "ran: uname -srm\n" || res.ExitCode != 0 {
		t.Errorf("result = %+v", res)
	}
	res, err = tr.Run(ctx, "fail")
	if err != nil {
		t.Fatalf("non-zero exit must not be an error: %v", err)
	}
	if res.ExitCode != 3 || res.Stderr != "boom\n" {
		t.Errorf("result = %+v", res)
	}
}

func TestSSHRunWithAgent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket agent")
	}
	f := newSSHFixture(t, echoHandler)
	// Unix socket paths are limited to ~104 bytes, so avoid long temp dirs.
	dir, err := os.MkdirTemp("", "navagent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	kr := agent.NewKeyring()
	priv, err := ssh.ParseRawPrivateKey(f.key.PEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(kr, c); _ = c.Close() }()
		}
	}()

	f.opts.AgentSocket = sock
	for _, creds := range []string{"", "agent"} {
		tg := f.target
		tg.Credentials = creds
		tr, err := f.pool(t).Dial(context.Background(), tg)
		if err != nil {
			t.Fatalf("credentials %q: %v", creds, err)
		}
		if res, err := tr.Run(context.Background(), "id"); err != nil || res.ExitCode != 0 {
			t.Fatalf("credentials %q: %+v %v", creds, res, err)
		}
	}
}

func TestSSHDefaultIdentityFiles(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	f.opts.IdentityFiles = []string{filepath.Join(t.TempDir(), "missing"), f.keyPath}
	tg := f.target
	tg.Credentials = ""
	if _, err := f.pool(t).Dial(context.Background(), tg); err != nil {
		t.Fatal(err)
	}
}

func TestSSHHostKeyVerification(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	dir := t.TempDir()

	// Unknown host: an empty known_hosts.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.opts.KnownHosts = []string{empty}
	_, err := f.pool(t).Dial(context.Background(), f.target)
	if !errors.Is(err, ErrHostKey) || !strings.Contains(err.Error(), "ssh-keyscan") || !strings.Contains(err.Error(), "SHA256:") {
		t.Errorf("unknown host: %v", err)
	}

	// Changed key: known_hosts holds a different key for the address.
	other := sshtest.NewServer(t, echoHandler)
	line := strings.Replace(other.KnownHostsLine(), ":"+strconv.Itoa(other.Port), ":"+strconv.Itoa(f.srv.Port), 1)
	wrong := filepath.Join(dir, "wrong")
	if err := os.WriteFile(wrong, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.opts.KnownHosts = []string{wrong}
	_, err = f.pool(t).Dial(context.Background(), f.target)
	if !errors.Is(err, ErrHostKey) || !strings.Contains(err.Error(), "MISMATCH") {
		t.Errorf("changed key: %v", err)
	}

	// No known_hosts file at all.
	f.opts.KnownHosts = []string{filepath.Join(dir, "nope")}
	_, err = f.pool(t).Dial(context.Background(), f.target)
	if !errors.Is(err, ErrHostKey) || !strings.Contains(err.Error(), "no known_hosts") {
		t.Errorf("missing file: %v", err)
	}
	if f.srv.Execs() != 0 {
		t.Error("no command may run when host key verification fails")
	}
}

func TestSSHAuthFailures(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	dir := t.TempDir()
	ctx := context.Background()
	p := f.pool(t)

	stranger := sshtest.NewKey(t)
	tg := f.target
	tg.Credentials = "file:" + stranger.WriteFile(t, dir, "stranger")
	if _, err := p.Dial(ctx, tg); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("unauthorized key: %v", err)
	}

	priv, err := ssh.ParseRawPrivateKey(f.key.PEM)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(dir, "encrypted")
	if err := os.WriteFile(enc, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	tg.Credentials = "file:" + enc
	if _, err := p.Dial(ctx, tg); err == nil || !strings.Contains(err.Error(), "passphrase-protected") {
		t.Errorf("encrypted key: %v", err)
	}

	tg.Credentials = "env:SSH_PASSWORD"
	if _, err := p.Dial(ctx, tg); !errors.Is(err, ErrUnsupported) {
		t.Errorf("env credentials: %v", err)
	}

	tg.Credentials = "agent"
	if _, err := p.Dial(ctx, tg); err == nil || !strings.Contains(err.Error(), "no ssh-agent") {
		t.Errorf("agent without agent: %v", err)
	}
}

func TestSSHConnectionReuse(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	p := f.pool(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 4; i++ {
		tr, err := p.Dial(ctx, f.target)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 10; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := tr.Run(ctx, "hostname"); err != nil {
					errs <- err
				}
			}()
		}
		_ = tr.Close() // closing a pooled transport keeps the connection
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := f.srv.Accepts(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
	if got := f.srv.Execs(); got != 40 {
		t.Errorf("execs = %d, want 40", got)
	}
}

func TestSSHMaxSessions(t *testing.T) {
	var cur, peak atomic.Int32
	h := func(context.Context, string, io.Writer, io.Writer) int {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		return 0
	}
	f := newSSHFixture(t, h)
	f.opts.MaxSessions = 2
	tr, err := f.pool(t).Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := tr.Run(context.Background(), "x"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > 2 {
		t.Errorf("peak concurrent sessions = %d, want <= 2", p)
	}
}

func TestSSHReconnectAfterDrop(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	ctx := context.Background()
	tr, err := f.pool(t).Dial(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Run(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	f.srv.DropConnections()
	// The drop is noticed asynchronously or on the next session open;
	// either way the next Run redials.
	res, err := tr.Run(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "ran: b\n" {
		t.Errorf("result = %+v", res)
	}
	if got := f.srv.Accepts(); got != 2 {
		t.Errorf("connections = %d, want 2", got)
	}
}

func TestSSHRunTimeout(t *testing.T) {
	stopped := make(chan struct{})
	h := func(ctx context.Context, _ string, _, _ io.Writer) int {
		<-ctx.Done()
		close(stopped)
		return 130
	}
	f := newSSHFixture(t, h)
	tr, err := f.pool(t).Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = tr.Run(ctx, "sleep 3600")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Run took %v after deadline", d)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Error("remote command was not stopped")
	}
}

func TestSSHConnectTimeout(t *testing.T) {
	// A listener that accepts but never speaks SSH.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	f := newSSHFixture(t, echoHandler)
	f.opts.ConnectTimeout = 200 * time.Millisecond
	tg := f.target
	tg.Port = ln.Addr().(*net.TCPAddr).Port
	// Trust the silent server's address so we get past host key loading.
	kh := filepath.Join(t.TempDir(), "kh")
	line := strings.Replace(f.srv.KnownHostsLine(), ":"+strconv.Itoa(f.srv.Port), ":"+strconv.Itoa(tg.Port), 1)
	if err := os.WriteFile(kh, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.opts.KnownHosts = []string{kh}
	start := time.Now()
	_, err = f.pool(t).Dial(context.Background(), tg)
	if err == nil {
		t.Fatal("expected handshake timeout")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("dial took %v, want about 200ms", d)
	}
}

func TestSSHPoolClosed(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	p := NewSSH(f.opts)
	tr, err := p.Dial(context.Background(), f.target)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Dial(context.Background(), f.target); err == nil {
		t.Error("dial on closed pool should fail")
	}
	_ = tr
}

func TestKnownAlgorithms(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	cb, algos, err := NewSSH(f.opts).hostKeyCallback(f.srv.Addr())
	if err != nil || cb == nil {
		t.Fatal(err)
	}
	if len(algos) != 1 || algos[0] != ssh.KeyAlgoED25519 {
		t.Errorf("algorithms = %v", algos)
	}
}

func TestNewDialerUsesPool(t *testing.T) {
	f := newSSHFixture(t, echoHandler)
	p := f.pool(t)
	d := NewDialer(p)
	for i := 0; i < 3; i++ {
		tr, err := d(context.Background(), f.target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Run(context.Background(), "x"); err != nil {
			t.Fatal(err)
		}
		_ = tr.Close()
	}
	if got := f.srv.Accepts(); got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
	if _, err := d(context.Background(), inventory.Target{Name: "l", Transport: "local"}); err != nil {
		t.Errorf("local through dialer: %v", err)
	}
}

// A session that closes without an exit status is run once more; a
// second such close is reported.
func TestSSHRunRetriesMissingExitStatus(t *testing.T) {
	var calls atomic.Int32
	f := newSSHFixture(t, func(_ context.Context, cmd string, stdout, _ io.Writer) int {
		n := calls.Add(1)
		if cmd == "always" || n == 1 {
			return sshtest.NoExitStatus
		}
		_, _ = io.WriteString(stdout, "ok\n")
		return 0
	})
	ctx := context.Background()
	tr, err := f.pool(t).Dial(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Run(ctx, "uname -srm")
	if err != nil || res.Stdout != "ok\n" || calls.Load() != 2 {
		t.Fatalf("after one missing exit status: %+v, %v, %d calls", res, err, calls.Load())
	}
	var missing *ssh.ExitMissingError
	if _, err := tr.Run(ctx, "always"); !errors.As(err, &missing) {
		t.Fatalf("always missing: err = %v", err)
	}
	calls.Store(0)
	if _, err := tr.Run(WithoutRetry(ctx), "sudo -n collector"); !errors.As(err, &missing) || calls.Load() != 1 {
		t.Fatalf("WithoutRetry: err = %v, %d calls, want the first failure and 1 call", err, calls.Load())
	}
}
