package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
)

// isolate gives a test its own state directory with no project selected.
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NAVIGATOR_STATE_DIR", dir)
	t.Setenv("NAVIGATOR_PROJECT", "")
	t.Setenv("NAVIGATOR_SITE", "")
	t.Setenv("NAVIGATOR_INVENTORY", "")
	t.Cleanup(func() { transport.UseKeyringService("") })
	return dir
}

func TestProjectsKeepDataApart(t *testing.T) {
	state := isolate(t)
	inv, err := filepath.Abs(exampleInventory)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())

	mustRun := func(args ...string) string {
		t.Helper()
		out, err := run(t, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	mustRun("project", "add", "acme", "--description", "ACME Corp", "--import", inv, "--site", "hq", "--use")
	mustRun("project", "add", "globex", "--inventory", inv)
	if _, err := run(t, "project", "add", "acme"); err == nil {
		t.Error("duplicate project accepted")
	}

	// nav project show follows the saved context, then --project.
	out := mustRun("project", "show", "-o", "json")
	var sc struct {
		Project, Site, Inventory string
		DataDir                  string `json:"data_dir"`
		KeyringService           string `json:"keyring_service"`
	}
	if err := json.Unmarshal([]byte(out), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Project != "acme" || sc.Site != "hq" || sc.KeyringService != "navigator/acme" ||
		sc.Inventory != filepath.Join(state, "projects", "acme", "sites", "hq", "navigator.yaml") {
		t.Errorf("scope = %+v", sc)
	}
	out = mustRun("--project", "globex", "project", "show", "-o", "json")
	if err := json.Unmarshal([]byte(out), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Project != "globex" || sc.Site != "default" || sc.Inventory != inv {
		t.Errorf("globex scope = %+v", sc)
	}

	// The site's inventory is read without -i.
	if out := mustRun("inventory", "list"); !strings.Contains(out, "web-1") {
		t.Errorf("acme inventory list:\n%s", out)
	}

	// Sites.
	mustRun("site", "add", "branch-2")
	out = mustRun("site", "list")
	if !strings.Contains(out, "branch-2") || !strings.Contains(out, "hq") {
		t.Errorf("site list:\n%s", out)
	}
	if _, err := run(t, "--site", "branch-2", "inventory", "list"); err == nil || !strings.Contains(err.Error(), "no inventory yet") {
		t.Errorf("empty site inventory: %v", err)
	}
	if _, err := run(t, "--site", "nope", "inventory", "list"); err == nil {
		t.Error("unknown site accepted")
	}

	// A map saved in one project is not seen from another.
	s := topology.Build(nil, topology.BuildOptions{Network: "default"})
	st := topology.Store{Dir: filepath.Join(state, "projects", "acme", "sites", "hq", "scans")}
	if _, err := st.Save(s); err != nil {
		t.Fatal(err)
	}
	mustRun("map", "-o", "json")
	if _, err := run(t, "--project", "globex", "map", "--from", "latest"); !errors.Is(err, topology.ErrNoSnapshot) {
		t.Errorf("globex saw acme's map: %v", err)
	}

	// Baselines live in the site.
	mustRun("baseline", "save", "empty", "--only", "map", "--note", "just the map")
	if out := mustRun("baseline", "list"); !strings.Contains(out, "just the map") {
		t.Errorf("baseline list:\n%s", out)
	}
	if out := mustRun("--project", "globex", "baseline", "list", "-o", "json"); strings.TrimSpace(out) != "[]" {
		t.Errorf("globex baselines = %s", out)
	}
	if _, err := run(t, "baseline", "save", "empty", "--only", "map"); err == nil {
		t.Error("baseline overwritten without --replace")
	}
	if _, err := run(t, "diff", "empty"); err != nil {
		t.Errorf("diff with nothing changed: %v", err)
	}

	// The keyring service follows the project.
	if transport.CurrentKeyringService() != "navigator/acme" {
		t.Errorf("keyring service = %s", transport.CurrentKeyringService())
	}

	// Back to the default project.
	mustRun("project", "use", "--none")
	out = mustRun("project", "show", "-o", "json")
	sc.Project, sc.Site, sc.Inventory = "", "", ""
	if err := json.Unmarshal([]byte(out), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Project != "" || sc.DataDir != state {
		t.Errorf("default scope = %+v", sc)
	}
	if _, err := run(t, "project", "remove", "acme"); err == nil {
		t.Error("remove without --yes succeeded")
	}
	mustRun("project", "remove", "acme", "--yes")
	if _, err := os.Stat(filepath.Join(state, "projects", "acme")); !os.IsNotExist(err) {
		t.Errorf("acme still there: %v", err)
	}
	// globex's inventory was used in place, so it is untouched.
	if _, err := os.Stat(inv); err != nil {
		t.Error(err)
	}
}

// TestBaselineDiffOverSSH saves a baseline of a host, changes the host,
// and checks that nav diff reports the change, leaves out uptime, and
// exits 2.
func TestBaselineDiffOverSSH(t *testing.T) {
	isolate(t)
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Chdir(t.TempDir())
	dir := t.TempDir()

	var mu sync.Mutex
	answers := map[string]string{
		linux.CmdHostname: "web-1\n",
		linux.CmdUname:    "Linux 6.8.0 x86_64\n",
		linux.CmdNproc:    "4\n",
		linux.CmdLoadavg:  "0.10 0.20 0.30 1/100 1234\n",
		linux.CmdMeminfo:  "MemTotal: 1000 kB\nMemAvailable: 800 kB\n",
		linux.CmdUptime:   "100.0 50.0\n",
	}
	set := func(cmd, out string) {
		mu.Lock()
		defer mu.Unlock()
		answers[cmd] = out
	}
	key := sshtest.NewKey(t)
	srv := sshtest.NewServer(t, func(_ context.Context, cmd string, stdout, stderr io.Writer) int {
		mu.Lock()
		out, ok := answers[cmd]
		mu.Unlock()
		if !ok {
			_, _ = fmt.Fprintf(stderr, "%s: not found\n", cmd)
			return 127
		}
		_, _ = io.WriteString(stdout, out)
		return 0
	}, key.Signer.PublicKey())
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
drift:
  ignore: ["mem_*"]
`, srv.WriteKnownHosts(t, dir), srv.Host, srv.Port, filepath.ToSlash(keyPath))
	if err := os.WriteFile(inv, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, "project", "add", "acme", "--inventory", inv, "--use"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := run(t, "baseline", "save", "golden"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// Only uptime moved: no drift.
	set(linux.CmdUptime, "999.0 50.0\n")
	if out, err := run(t, "diff", "golden"); err != nil {
		t.Fatalf("uptime-only diff: %v\n%s", err, out)
	}
	// A kernel upgrade is drift.
	set(linux.CmdUname, "Linux 6.9.1 x86_64\n")
	out, err := run(t, "diff", "golden", "-o", "json")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("err = %v, want exit 2\n%s", err, out)
	}
	var rep drift.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var kernel bool
	for _, c := range rep.Changes {
		if strings.Contains(c.Item, "uptime") {
			t.Errorf("volatile change reported: %+v", c)
		}
		if c.Section == drift.SectionFacts && strings.Contains(c.After, "6.9.1") {
			kernel = true
		}
	}
	if !kernel || rep.From != "baseline golden" || rep.To != "live" {
		t.Errorf("report = %+v", rep)
	}

	// Saved runs compare the same way: latest against the baseline.
	if out, err := run(t, "collect", "--save"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := run(t, "runs", "list"); err != nil || !strings.Contains(out, "collect") {
		t.Errorf("runs list: %v\n%s", err, out)
	}
	if _, err := run(t, "diff", "golden", "latest", "--only", "facts"); !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("golden vs latest: %v", err)
	}
	if _, err := run(t, "diff", "golden", "latest", "--only", "checks"); err != nil {
		t.Errorf("checks were not saved in a run, so nothing to compare: %v", err)
	}
	// Two baselines.
	if out, err := run(t, "baseline", "save", "after"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := run(t, "diff", "golden", "after"); !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("golden vs after: %v", err)
	}
	if _, err := run(t, "diff", "after", "after"); err != nil {
		t.Errorf("after vs after: %v", err)
	}
	if out, err := run(t, "baseline", "show", "golden"); err != nil || !strings.Contains(out, "web-1") {
		t.Errorf("show: %v\n%s", err, out)
	}
	if _, err := run(t, "baseline", "delete", "after"); err != nil {
		t.Error(err)
	}
	if _, err := run(t, "diff", "after"); err == nil {
		t.Error("diff against a deleted baseline succeeded")
	}
}

func TestMapDiff(t *testing.T) {
	state := isolate(t)
	t.Chdir(t.TempDir())
	st := topology.Store{Dir: filepath.Join(state, "scans")}
	s1 := topology.Build(nil, topology.BuildOptions{Network: "default"})
	if _, err := st.Save(s1); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "map", "diff"); !errors.Is(err, topology.ErrNoSnapshot) {
		t.Errorf("one snapshot: %v", err)
	}
	s2 := topology.Build(nil, topology.BuildOptions{Network: "default"})
	s2.FinishedAt = s1.FinishedAt.Add(1e9)
	s2.Devices = append(s2.Devices, topology.Device{ID: "new", Name: "new-switch", Role: topology.RoleSwitch})
	if _, err := st.Save(s2); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "map", "diff")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 || !strings.Contains(out, "new-switch") {
		t.Errorf("map diff: %v\n%s", err, out)
	}
}
