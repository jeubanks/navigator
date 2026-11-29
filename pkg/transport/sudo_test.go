package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// fakeSudo emulates sudo -n, sudo -S -v and sudo -S -- sh -c, in front of
// echoHandler.
type fakeSudo struct {
	password string // "" means NOPASSWD
	tty      bool   // emulate Defaults requiretty
	hang     bool   // never answer validation

	failures atomic.Int32
	reads    atomic.Int32
	mu       sync.Mutex
	inner    []string
}

func (f *fakeSudo) set(password string, hang bool) {
	f.mu.Lock()
	f.password, f.hang = password, hang
	f.mu.Unlock()
}

func (f *fakeSudo) handler(ctx context.Context, cmd string, stdout, stderr io.Writer) int {
	f.mu.Lock()
	password, hang := f.password, f.hang
	f.mu.Unlock()
	if inner, ok := strings.CutPrefix(cmd, "sudo -n "); ok {
		if password != "" {
			_, _ = io.WriteString(stderr, "sudo: a password is required\n")
			return 1
		}
		return echoHandler(ctx, inner, stdout, stderr)
	}
	rest, ok := strings.CutPrefix(cmd, "sudo -S -p '")
	if !ok {
		return echoHandler(ctx, cmd, stdout, stderr)
	}
	prompt, rest, _ := strings.Cut(rest, "' ")
	if f.tty {
		_, _ = io.WriteString(stderr, "sudo: sorry, you must have a tty to run sudo\n")
		return 1
	}
	if hang {
		<-ctx.Done()
		return 1
	}
	if password != "" {
		_, _ = io.WriteString(stderr, prompt)
		f.reads.Add(1)
		line, _ := bufio.NewReader(sshtest.Stdin(ctx)).ReadString('\n')
		if strings.TrimSuffix(line, "\n") != password {
			f.failures.Add(1)
			_, _ = fmt.Fprintf(stderr, "\nSorry, try again.\n%s\nsudo: 1 incorrect password attempt\n", prompt)
			return 1
		}
	}
	if rest == "-v" {
		return 0
	}
	shArg, ok := strings.CutPrefix(rest, "-- sh -c ")
	if !ok {
		_, _ = io.WriteString(stderr, "fake sudo: unexpected "+rest)
		return 2
	}
	script := strings.ReplaceAll(shArg[1:len(shArg)-1], `'\''`, "'")
	inner, ok := strings.CutPrefix(script, "exec </dev/null; ")
	if !ok {
		_, _ = io.WriteString(stderr, "fake sudo: stdin not redirected: "+script)
		return 2
	}
	f.mu.Lock()
	f.inner = append(f.inner, inner)
	f.mu.Unlock()
	return echoHandler(ctx, inner, stdout, stderr)
}

func sudoFixture(t *testing.T, fs *fakeSudo, become string) (*SSH, inventory.Target, *atomic.Int32) {
	t.Helper()
	f := newSSHFixture(t, fs.handler)
	var prompts atomic.Int32
	f.opts.SudoPrompt = func(string, string) (string, error) {
		prompts.Add(1)
		return "root-pw", nil
	}
	p := NewSSH(f.opts)
	t.Cleanup(func() { _ = p.Close() })
	tg := f.target
	tg.BecomeCredentials = become
	return p, tg, &prompts
}

func privileged(t *testing.T, p *SSH, tg inventory.Target) Privileged {
	t.Helper()
	tr, err := p.Dial(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	return tr.(Privileged)
}

func TestSudoPassword(t *testing.T) {
	fs := &fakeSudo{password: "root-pw"}
	p, tg, prompts := sudoFixture(t, fs, "password")
	pr := privileged(t, p, tg)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := fmt.Sprintf("ss -tulnp | grep ':%d'", i)
			res, err := pr.RunPrivileged(context.Background(), cmd)
			if err != nil {
				t.Error(err)
				return
			}
			if res.Stdout != "ran: "+cmd+"\n" || strings.Contains(res.Stderr, sudoPrompt) {
				t.Errorf("result = %+v", res)
			}
		}()
	}
	wg.Wait()
	if prompts.Load() != 1 {
		t.Errorf("prompts = %d, want 1", prompts.Load())
	}
	// One validation plus one read per command, all with the right password.
	if fs.reads.Load() != 7 || fs.failures.Load() != 0 {
		t.Errorf("reads = %d, failures = %d", fs.reads.Load(), fs.failures.Load())
	}
}

func TestSudoWrongPasswordTriedOnce(t *testing.T) {
	fs := &fakeSudo{password: "other"}
	p, tg, _ := sudoFixture(t, fs, "password")
	pr := privileged(t, p, tg)
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = pr.RunPrivileged(context.Background(), "nft list ruleset")
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if !errors.Is(err, ErrSudo) || !strings.Contains(err.Error(), "sudo password rejected") {
			t.Errorf("err = %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "root-pw") {
			t.Errorf("password leaked into error: %v", err)
		}
	}
	// PAM faillock counts every attempt: only the validation may fail.
	if fs.failures.Load() != 1 {
		t.Errorf("sudo password attempts that failed = %d, want 1", fs.failures.Load())
	}
}

func TestSudoNoBecomeCredentials(t *testing.T) {
	// NOPASSWD: plain sudo -n.
	fs := &fakeSudo{}
	p, tg, prompts := sudoFixture(t, fs, "")
	res, err := privileged(t, p, tg).RunPrivileged(context.Background(), "ufw status")
	if err != nil || res.Stdout != "ran: ufw status\n" {
		t.Fatalf("res = %+v, %v", res, err)
	}
	// sudo wants a password nav was not given: sudo -n fails, not hangs.
	fs.set("root-pw", false)
	res, err = privileged(t, p, tg).RunPrivileged(context.Background(), "ufw status")
	if err != nil || res.ExitCode != 1 || !strings.Contains(res.Stderr, "a password is required") {
		t.Errorf("res = %+v, %v", res, err)
	}
	if prompts.Load() != 0 {
		t.Errorf("prompted %d times", prompts.Load())
	}
}

func TestSudoBecomeSSHReusesLoginPassword(t *testing.T) {
	fs := &fakeSudo{password: "s3cret"}
	srv := sshtest.NewServerWithOptions(t, fs.handler, sshtest.Options{Passwords: map[string]string{"ops": "s3cret"}})
	_, opts, tg := passwordFixture(t, sshtest.Options{})
	tg.Address, tg.Port = srv.Host, srv.Port
	opts.KnownHosts = []string{srv.WriteKnownHosts(t, t.TempDir())}
	var prompts atomic.Int32
	opts.Prompt = countingPrompt("s3cret", &prompts)
	opts.SudoPrompt = func(string, string) (string, error) {
		t.Error("asked for a sudo password although become_credentials is ssh")
		return "", errors.New("no")
	}
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	tg.BecomeCredentials = "ssh"
	if err := p.PreparePasswords([]inventory.Target{tg}); err != nil {
		t.Fatal(err)
	}
	res, err := privileged(t, p, tg).RunPrivileged(context.Background(), "firewall-cmd --list-all")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("res = %+v, %v", res, err)
	}
	if prompts.Load() != 1 {
		t.Errorf("prompts = %d, want 1", prompts.Load())
	}

	// With key login there is no password to reuse.
	f := newSSHFixture(t, fs.handler)
	kp := NewSSH(f.opts)
	t.Cleanup(func() { _ = kp.Close() })
	kt := f.target
	kt.BecomeCredentials = "ssh"
	if _, err := privileged(t, kp, kt).RunPrivileged(context.Background(), "x"); !errors.Is(err, ErrSudo) {
		t.Errorf("err = %v, want ErrSudo", err)
	}
}

func TestSudoKeyring(t *testing.T) {
	fs := &fakeSudo{password: "root-pw"}
	f := newSSHFixture(t, fs.handler)
	f.opts.Keyring = func(name string) (string, error) {
		if name == "lab-root" {
			return "root-pw", nil
		}
		return "", ErrNoSecret
	}
	p := NewSSH(f.opts)
	t.Cleanup(func() { _ = p.Close() })
	tg := f.target
	tg.BecomeCredentials = "keyring:lab-root"
	if _, err := privileged(t, p, tg).RunPrivileged(context.Background(), "ss -tulnp"); err != nil {
		t.Fatal(err)
	}
	tg.BecomeCredentials = "keyring:missing"
	if err := p.PreparePasswords([]inventory.Target{tg}); !errors.Is(err, ErrNoSecret) {
		t.Errorf("err = %v, want ErrNoSecret", err)
	}
}

func TestSudoRequiresTTY(t *testing.T) {
	p, tg, _ := sudoFixture(t, &fakeSudo{password: "root-pw", tty: true}, "password")
	_, err := privileged(t, p, tg).RunPrivileged(context.Background(), "ss")
	if !errors.Is(err, ErrSudo) || !strings.Contains(err.Error(), "requiretty") {
		t.Errorf("err = %v", err)
	}
}

func TestSudoTimeoutIsRetried(t *testing.T) {
	fs := &fakeSudo{password: "root-pw", hang: true}
	p, tg, _ := sudoFixture(t, fs, "password")
	pr := privileged(t, p, tg)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := pr.RunPrivileged(ctx, "ss"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline", err)
	}
	// A timeout says nothing about the password: the next run validates again.
	fs.set("root-pw", false)
	if _, err := pr.RunPrivileged(context.Background(), "ss"); err != nil {
		t.Errorf("after timeout: %v", err)
	}
}

func TestSudoInvalidBecomeRef(t *testing.T) {
	p, tg, _ := sudoFixture(t, &fakeSudo{}, "env:SUDO_PW")
	if _, err := p.Dial(context.Background(), tg); !errors.Is(err, ErrUnsupported) {
		t.Errorf("err = %v", err)
	}
}

func TestShellQuote(t *testing.T) {
	if got := sudoCommand(`grep -c '^ii'`); got != `sudo -S -p '`+sudoPrompt+`' -- sh -c 'exec </dev/null; grep -c '\''^ii'\'''` {
		t.Errorf("got %s", got)
	}
}
