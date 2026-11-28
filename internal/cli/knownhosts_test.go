package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// TestKnownHostsPerSite checks that a project site trusts only its own
// known_hosts: not ~/.ssh/known_hosts, and not another project's file.
func TestKnownHostsPerSite(t *testing.T) {
	state := isolate(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	dir := t.TempDir()

	key := sshtest.NewKey(t)
	srv := sshtest.NewServer(t, sshtest.Commands(map[string]string{
		linux.CmdHostname: "web-1\n",
		linux.CmdUname:    "Linux 6.8.0 x86_64\n",
		linux.CmdNproc:    "4\n",
		linux.CmdLoadavg:  "0.10 0.20 0.30 1/100 1234\n",
		linux.CmdMeminfo:  "MemTotal: 1000 kB\nMemAvailable: 800 kB\n",
		linux.CmdUptime:   "100.0 50.0\n",
	}), key.Signer.PublicKey())
	// The user's own known_hosts trusts the server.
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(srv.KnownHostsLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "inv.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: ops
  ssh:
    connect_timeout: 2s
targets:
  - name: web-1
    kind: host
    platform: linux
    address: %s
    port: %d
    credentials: "file:%s"
`, srv.Host, srv.Port, filepath.ToSlash(key.WriteFile(t, dir, "id")))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"acme", "globex"} {
		if out, err := run(t, "project", "add", p, "--inventory", inv); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	addr := srv.Addr()

	// The default project still reads ~/.ssh/known_hosts.
	if out, err := run(t, "check", "-i", inv, "-o", "json"); err != nil {
		t.Fatalf("default project: %v\n%s", err, out)
	}
	// A project site does not, and says how to trust the host.
	out, err := run(t, "--project", "acme", "check", "-o", "json")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 || !strings.Contains(out, "nav known-hosts add") || !strings.Contains(out, "site acme/default") {
		t.Fatalf("acme before trust: %v\n%s", err, out)
	}
	siteFile := filepath.Join(state, "projects", "acme", "sites", "default", "known_hosts")
	if _, err := os.Stat(siteFile); err != nil {
		t.Errorf("site known_hosts not created: %v", err)
	}

	// import copies the key the user already trusts.
	out, err = run(t, "--project", "acme", "known-hosts", "import")
	if err != nil || !strings.Contains(out, "imported") {
		t.Fatalf("import: %v\n%s", err, out)
	}
	if out, err := run(t, "--project", "acme", "check", "-o", "json"); err != nil {
		t.Fatalf("acme after import: %v\n%s", err, out)
	}
	if out, err := run(t, "--project", "acme", "known-hosts", "list"); err != nil || !strings.Contains(out, "SHA256:") || !strings.Contains(out, siteFile) {
		t.Errorf("list: %v\n%s", err, out)
	}
	// globex is still untrusted: acme's file is not shared.
	if _, err := run(t, "--project", "globex", "check", "-o", "json"); !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("globex trusted acme's key: %v", err)
	}

	// remove, then add asks and writes on "y".
	if out, err := run(t, "--project", "acme", "known-hosts", "remove", addr); err != nil || !strings.Contains(out, "removed 1 line") {
		t.Fatalf("remove: %v\n%s", err, out)
	}
	if out, _ := runStdin(t, "n\n", "--project", "acme", "known-hosts", "add", addr); !strings.Contains(out, "not trusted") {
		t.Errorf("add answered no:\n%s", out)
	}
	if out, err := runStdin(t, "y\n", "--project", "acme", "known-hosts", "add", addr); err != nil || !strings.Contains(out, "1 host key(s) added") {
		t.Fatalf("add: %v\n%s", err, out)
	}
	if out, err := run(t, "--project", "acme", "known-hosts", "add", "-t", "web-1"); err != nil || !strings.Contains(out, "already trusted") {
		t.Errorf("add again: %v\n%s", err, out)
	}
	if out, err := run(t, "--project", "acme", "check", "-o", "json"); err != nil {
		t.Fatalf("acme after add: %v\n%s", err, out)
	}

	// A different key on file for the address is refused, not replaced.
	other := sshtest.NewServer(t, sshtest.Commands(nil))
	line := strings.Replace(other.KnownHostsLine(), other.Addr(), addr, 1)
	line = strings.Replace(line, fmt.Sprintf("[%s]:%d", other.Host, other.Port), fmt.Sprintf("[%s]:%d", srv.Host, srv.Port), 1)
	gfile := filepath.Join(state, "projects", "globex", "sites", "default", "known_hosts")
	if err := os.WriteFile(gfile, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "--project", "globex", "known-hosts", "add", "--yes", addr); !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("changed key was not refused: %v", err)
	}
	if b, _ := os.ReadFile(gfile); strings.Count(string(b), "\n") != 1 {
		t.Errorf("globex known_hosts changed:\n%s", b)
	}
}
