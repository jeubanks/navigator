package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/kubernetes"
	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/modules/mikrotik"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

const exampleInventory = "../../examples/inventory.yaml"

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runStdin(t, "", args...)
}

func runStdin(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	reg := module.NewRegistry()
	for _, m := range []module.Module{linux.New(), mikrotik.New(), kubernetes.New()} {
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	cmd := NewRootCmd(reg)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestModulesListJSON(t *testing.T) {
	out, err := run(t, "modules", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var mods []struct {
		Name         string   `json:"name"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(out), &mods); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out)
	}
	if len(mods) != 3 || mods[0].Name != "kubernetes" || mods[1].Name != "linux" || mods[2].Name != "mikrotik" {
		t.Errorf("modules = %+v", mods)
	}
}

func TestInventoryListSelectors(t *testing.T) {
	out, err := run(t, "inventory", "list", "-i", exampleInventory, "-l", "site=dc1", "--kind", "switch")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "sw-core-1") || !strings.Contains(out, "sw-leaf-1") || strings.Contains(out, "web-1") {
		t.Errorf("unexpected table:\n%s", out)
	}

	out, err = run(t, "inv", "list", "-i", exampleInventory, "-g", "nope", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Errorf("empty selection should render [], got %q", out)
	}
}

func TestCheckStubsSkip(t *testing.T) {
	out, err := run(t, "check", "-i", exampleInventory, "-t", "k8s-prod")
	if err != nil {
		t.Fatalf("stub checks should not fail the run: %v", err)
	}
	if strings.Count(out, "skip") != 1 {
		t.Errorf("want one skipped check:\n%s", out)
	}
}

func TestCollectStubExitsTwo(t *testing.T) {
	_, err := run(t, "collect", "-i", exampleInventory, "-t", "k8s-prod", "-o", "json")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("want exit code 2, got %v", err)
	}
}

func TestBadFlags(t *testing.T) {
	cases := [][]string{
		{"version", "-o", "xml"},
		{"inventory", "list", "-i", exampleInventory, "-t", "missing"},
		{"inventory", "list", "-i", exampleInventory, "--kind", "toaster"},
		{"check", "-i", exampleInventory, "-m", "nope"},
		{"inventory", "list", "-i", "does-not-exist.yaml"},
	}
	for _, args := range cases {
		if _, err := run(t, args...); err == nil {
			t.Errorf("%v: expected error", args)
		}
	}
}

// TestCheckOverSSH drives the CLI against an inventory whose host is an
// in-process SSH server, so the whole path (inventory, SSH pool, engine,
// Linux module) runs without a real host.
func TestCheckOverSSH(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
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
	keyPath := key.WriteFile(t, dir, "id")
	inv := filepath.Join(dir, "inv.yaml")
	body := fmt.Sprintf(`defaults:
  transport: ssh
  user: ops
  ssh:
    known_hosts: [%q]
    connect_timeout: 2s
targets:
  - name: web-1
    kind: host
    platform: linux
    address: %s
    port: %d
    credentials: "file:%s"
`, srv.WriteKnownHosts(t, dir), srv.Host, srv.Port, filepath.ToSlash(keyPath))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "check", "-i", inv, "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Count(out, `"pass"`) != 2 {
		t.Errorf("want two passing checks:\n%s", out)
	}

	// An untrusted host key fails the target, not the process.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "check", "-i", inv, "--known-hosts", empty, "-o", "json")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 || !strings.Contains(out, "not in known_hosts") {
		t.Errorf("unknown host: err=%v\n%s", err, out)
	}
}

func TestLocalhostFallbackOnNonLinuxExplains(t *testing.T) {
	old := controllerOS
	controllerOS = "darwin"
	t.Cleanup(func() { controllerOS = old })
	t.Setenv("NAVIGATOR_INVENTORY", "")
	t.Chdir(t.TempDir())

	reg := module.NewRegistry()
	if err := reg.Register(linux.New()); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(reg)
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"check"})
	err := cmd.Execute()
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 {
		t.Fatalf("err = %v, want exit 2", err)
	}
	if !strings.Contains(errOut.String(), "nav reads only Linux locally, and this machine is darwin") {
		t.Errorf("stderr missing note:\n%s", errOut.String())
	}
	if !strings.Contains(out.String(), "host modules support: linux") {
		t.Errorf("stdout missing supported platforms:\n%s", out.String())
	}
}

// TestMain keeps every test away from the user's saved snapshots: nav map
// and nav check read the latest one by default.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nav-state-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("NAVIGATOR_STATE_DIR", dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
