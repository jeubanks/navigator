package linux

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// recordedOutput maps each command to its recorded stdout in testdata.
func recordedOutput(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{
		CmdHostname: "hostname.txt",
		CmdUname:    "uname.txt",
		CmdNproc:    "nproc.txt",
		CmdLoadavg:  "loadavg.txt",
		CmdMeminfo:  "meminfo.txt",
		CmdUptime:   "uptime.txt",
	}
	out := map[string]string{}
	for cmd, name := range files {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		out[cmd] = string(b)
	}
	return out
}

// TestOverSSH runs collect and check against an in-process SSH server, on
// one pooled connection.
func TestOverSSH(t *testing.T) {
	dir := t.TempDir()
	key := sshtest.NewKey(t)
	srv := sshtest.NewServer(t, sshtest.Commands(recordedOutput(t)), key.Signer.PublicKey())
	pool := transport.NewSSH(transport.SSHOptions{
		KnownHosts:    []string{srv.WriteKnownHosts(t, dir)},
		AgentSocket:   filepath.Join(dir, "no-agent"),
		IdentityFiles: []string{},
	})
	t.Cleanup(func() { _ = pool.Close() })
	tg := inventory.Target{
		Name: "web-1", Kind: inventory.KindHost, Platform: "linux", Transport: "ssh",
		Address: srv.Host, Port: srv.Port, User: "ops",
		Credentials: "file:" + key.WriteFile(t, dir, "id"),
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		env := module.NewEnv(tg, transport.NewDialer(pool), nil)
		f, err := New().Collect(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		if f.Data["hostname"] != "web-1" || f.Data["cpus"] != 4 {
			t.Errorf("facts = %v", f.Data)
		}
		checks, err := New().Check(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range checks {
			if c.Status != module.StatusPass && c.Status != module.StatusSkip {
				t.Errorf("%s = %s: %s", c.ID, c.Status, c.Message)
			}
		}
		_ = env.Close()
	}
	if srv.Accepts() != 1 {
		t.Errorf("connections = %d, want 1 (pooled)", srv.Accepts())
	}
}

func TestLocalOnNonLinuxController(t *testing.T) {
	old := controllerOS
	controllerOS = "darwin"
	t.Cleanup(func() { controllerOS = old })
	env := module.NewEnv(inventory.Target{Name: "localhost", Kind: inventory.KindHost, Transport: "local"}, transport.Dial, nil)
	if _, err := New().Collect(context.Background(), env); !errors.Is(err, ErrNotLinuxController) {
		t.Errorf("err = %v, want ErrNotLinuxController", err)
	}
}
