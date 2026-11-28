package transport

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// passwordFixture is a server that accepts only passwords, and a target that
// uses them.
func passwordFixture(t *testing.T, o sshtest.Options) (*sshtest.Server, SSHOptions, inventory.Target) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	if o.Passwords == nil {
		o.Passwords = map[string]string{"ops": "s3cret"}
	}
	srv := sshtest.NewServerWithOptions(t, echoHandler, o)
	dir := t.TempDir()
	opts := SSHOptions{
		KnownHosts:     []string{srv.WriteKnownHosts(t, dir)},
		AgentSocket:    filepath.Join(dir, "no-agent"),
		IdentityFiles:  []string{},
		ConnectTimeout: 2 * time.Second,
	}
	tg := inventory.Target{
		Name: "web-1", Kind: inventory.KindHost, Transport: "ssh",
		Address: srv.Host, Port: srv.Port, User: "ops", Credentials: "password",
	}
	return srv, opts, tg
}

// countingPrompt answers with pw and counts calls.
func countingPrompt(pw string, n *atomic.Int32) func(string, string) (string, error) {
	return func(string, string) (string, error) {
		n.Add(1)
		return pw, nil
	}
}

func runEcho(t *testing.T, p *SSH, tg inventory.Target) {
	t.Helper()
	tr, err := p.Dial(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Run(context.Background(), "uptime")
	if err != nil || res.Stdout != "ran: uptime\n" {
		t.Fatalf("Run = %+v, %v", res, err)
	}
}

func TestSSHPasswordPrompt(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    sshtest.Options
	}{
		{"password method", sshtest.Options{}},
		{"keyboard-interactive only", sshtest.Options{KeyboardInteractive: true, NoPasswordMethod: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, opts, tg := passwordFixture(t, tc.o)
			var prompts atomic.Int32
			var gotUser, gotAddr string
			opts.Prompt = func(u, a string) (string, error) {
				gotUser, gotAddr = u, a
				prompts.Add(1)
				return "s3cret", nil
			}
			p := NewSSH(opts)
			t.Cleanup(func() { _ = p.Close() })
			runEcho(t, p, tg)
			if gotUser != "ops" || gotAddr != srv.Addr() {
				t.Errorf("prompted for %s@%s", gotUser, gotAddr)
			}

			// A dropped connection redials with the remembered password.
			srv.DropConnections()
			time.Sleep(50 * time.Millisecond)
			runEcho(t, p, tg)
			if prompts.Load() != 1 {
				t.Errorf("prompts = %d, want 1", prompts.Load())
			}
			if srv.Accepts() != 2 {
				t.Errorf("accepts = %d, want 2", srv.Accepts())
			}
		})
	}
}

func TestSSHPasswordRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    sshtest.Options
	}{
		{"password method", sshtest.Options{}},
		{"keyboard-interactive only", sshtest.Options{KeyboardInteractive: true, NoPasswordMethod: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, opts, tg := passwordFixture(t, tc.o)
			var prompts atomic.Int32
			opts.Prompt = countingPrompt("wrong", &prompts)
			p := NewSSH(opts)
			t.Cleanup(func() { _ = p.Close() })
			_, err := p.Dial(context.Background(), tg)
			if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "password rejected") {
				t.Fatalf("err = %v, want ErrAuth with a hint", err)
			}
			// The rejected password is forgotten, so the next dial asks again.
			if _, err := p.Dial(context.Background(), tg); !errors.Is(err, ErrAuth) {
				t.Fatalf("second dial err = %v", err)
			}
			if prompts.Load() != 2 {
				t.Errorf("prompts = %d, want 2", prompts.Load())
			}
		})
	}
}

func TestSSHPasswordNotAllowedByServer(t *testing.T) {
	// The server takes keys only, like sshd with PasswordAuthentication no.
	f := newSSHFixture(t, echoHandler)
	opts := f.opts
	var prompts atomic.Int32
	opts.Prompt = countingPrompt("s3cret", &prompts)
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	tg := f.target
	tg.Credentials = "password"
	if _, err := p.Dial(context.Background(), tg); !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func TestSSHPasswordWithoutPrompt(t *testing.T) {
	srv, opts, tg := passwordFixture(t, sshtest.Options{})
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	_, err := p.Dial(context.Background(), tg)
	if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "keyring") {
		t.Fatalf("err = %v, want ErrAuth pointing at the keyring", err)
	}
	if srv.Accepts() != 0 {
		t.Errorf("dialled %d times without a password", srv.Accepts())
	}
}

func TestSSHPasswordFromKeyring(t *testing.T) {
	_, opts, tg := passwordFixture(t, sshtest.Options{})
	var lookups []string
	opts.Keyring = func(name string) (string, error) {
		lookups = append(lookups, name)
		if name == "lab" {
			return "s3cret", nil
		}
		return "", ErrNoSecret
	}
	opts.Prompt = func(string, string) (string, error) {
		t.Error("prompted although the keyring has the password")
		return "", errors.New("no")
	}
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	tg.Credentials = "keyring:lab"
	runEcho(t, p, tg)

	tg.Credentials = "keyring:missing"
	if _, err := p.Dial(context.Background(), tg); !errors.Is(err, ErrNoSecret) {
		t.Errorf("err = %v, want ErrNoSecret", err)
	}
	if strings.Join(lookups, ",") != "lab,missing" {
		t.Errorf("lookups = %v", lookups)
	}
}

func TestSSHPreparePasswords(t *testing.T) {
	srv, opts, tg := passwordFixture(t, sshtest.Options{Passwords: map[string]string{"ops": "a", "admin": "b"}})
	var asked []string
	opts.Prompt = func(u, _ string) (string, error) {
		asked = append(asked, u)
		return map[string]string{"ops": "a", "admin": "b"}[u], nil
	}
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	tg2 := tg
	tg2.Name = "web-1-alias"
	tg3 := tg
	tg3.Name, tg3.User = "web-1-admin", "admin"
	keyTarget := tg
	keyTarget.Name, keyTarget.Credentials = "keyed", "agent"
	local := inventory.Target{Name: "localhost", Transport: "local", Credentials: "password"}
	targets := []inventory.Target{tg, tg2, tg3, keyTarget, local}
	if err := p.PreparePasswords(targets); err != nil {
		t.Fatal(err)
	}
	// One prompt per user and address, none for key or local targets.
	if strings.Join(asked, ",") != "ops,admin" {
		t.Errorf("asked = %v", asked)
	}
	if srv.Accepts() != 0 {
		t.Errorf("PreparePasswords dialled %d times", srv.Accepts())
	}
	runEcho(t, p, tg2)
	runEcho(t, p, tg3)
	if len(asked) != 2 {
		t.Errorf("asked again during the run: %v", asked)
	}
}

func TestSSHUnknownCredentialsScheme(t *testing.T) {
	_, opts, tg := passwordFixture(t, sshtest.Options{})
	p := NewSSH(opts)
	t.Cleanup(func() { _ = p.Close() })
	tg.Credentials = "env:PASSWORD"
	if _, err := p.Dial(context.Background(), tg); !errors.Is(err, ErrUnsupported) {
		t.Errorf("err = %v, want ErrUnsupported", err)
	}
}
