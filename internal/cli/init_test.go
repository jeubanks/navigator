package cli

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/modules/kubernetes"
	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/modules/mikrotik"
	"github.com/jeubanks/navigator/modules/snmp"
	"github.com/jeubanks/navigator/pkg/discovery"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/setup"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/transport/sshtest"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// initEnv is a fake terminal, keyring and network for nav init: the
// sweep finds one Linux host (an sshtest server on 127.0.0.1).
type initEnv struct {
	state  string
	key    sshtest.Key
	keyF   string
	srv    *sshtest.Server
	stored map[string]string
	script *scriptAsker
}

func newInitEnv(t *testing.T) *initEnv {
	t.Helper()
	e := &initEnv{state: isolate(t), key: sshtest.NewKey(t), stored: map[string]string{}}
	t.Chdir(t.TempDir())
	// Two networks: nav must not tick either for the user.
	fakeSweepEnv(t, []discovery.LocalNet{
		{Interface: "en0", Addr: netip.MustParseAddr("10.9.0.5"), Prefix: netip.MustParsePrefix("10.9.0.0/24")},
		{Interface: "en1", Addr: netip.MustParseAddr("10.8.0.5"), Prefix: netip.MustParsePrefix("10.8.0.0/24")},
	})
	e.srv = sweptLinux(t, e.key)
	hk := sweepHooks
	sweepHooks = func(o *discovery.Options) { hk(o); o.Ports = []int{e.srv.Port}; o.MNDP = false }
	e.keyF = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(e.keyF, e.key.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	kg, ks, term, na := keyringGet, keyringSet, stdinIsTerminal, newAsker
	t.Cleanup(func() { keyringGet, keyringSet, stdinIsTerminal, newAsker = kg, ks, term, na })
	keyringGet = func(name string) (string, error) {
		if v, ok := e.stored[transport.CurrentKeyringService()+"/"+name]; ok {
			return v, nil
		}
		return "", transport.ErrNoSecret
	}
	keyringSet = func(name, pw string) error { e.stored[transport.CurrentKeyringService()+"/"+name] = pw; return nil }
	stdinIsTerminal = func() bool { return e.script != nil }
	newAsker = func(*cobra.Command, *initFlags) asker { return e.script }
	return e
}

func (e *initEnv) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	reg := module.NewRegistry()
	for _, m := range []module.Module{linux.New(), mikrotik.New(), snmp.New(), kubernetes.New()} {
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	cmd := NewRootCmd(reg)
	var errb bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&errb)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return errb.String(), err
}

func (e *initEnv) createScript() *scriptAsker {
	return &scriptAsker{
		answers: map[string]string{
			"project": "acme", "project.description": "ACME Corp", "site": "hq",
			"ranges.extra": "127.0.0.1", "timing": "aggressive",
			"linux.user": "nav", "linux.credentials": "file", "linux.credentials.file": e.keyF,
			"linux.become_credentials": "none",
			"snmp.vars.snmp_version":   "2c", "snmp.credentials": "keyring", "snmp.credentials.keyring": "snmp-ro",
			"snmp.credentials.store": "true", "snmp.credentials.secret": "s3cret-community", "snmp.credentials.again": "s3cret-community",
			"hand": "false",
		},
		multi: map[string][]string{"devices": {"linux", "snmp"}},
	}
}

func TestInitCreatesSite(t *testing.T) {
	e := newInitEnv(t)
	e.script = e.createScript()
	answers := filepath.Join(t.TempDir(), "acme-hq.yaml")
	stderr, err := e.run(t, "init", "--save-answers", answers)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	// Two local networks: neither was ticked for the user.
	if !slices.Contains(e.script.asked, "ranges.local") {
		t.Fatalf("not asked for networks: %v", e.script.asked)
	}
	if e.stored["navigator/acme/snmp-ro"] != "s3cret-community" {
		t.Errorf("keyring = %v (want it in the project's own service)", e.stored)
	}
	ws := &workspace.Workspace{Root: e.state}
	p, err := ws.Project("acme")
	if err != nil || p.Description != "ACME Corp" {
		t.Fatalf("project %+v, %v", p, err)
	}
	dir := ws.SiteDir(p, "hq")
	b, err := os.ReadFile(filepath.Join(dir, "navigator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.Parse(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if l := inv.Access["linux"]; l.User != "nav" || l.Credentials != "file:"+e.keyF || l.BecomeCredentials != "" {
		t.Errorf("linux profile %+v", l)
	}
	if s := inv.Access["snmp"]; s.Transport != "snmp" || s.Credentials != "keyring:snmp-ro" || s.Vars["snmp_version"] != "2c" {
		t.Errorf("snmp profile %+v", s)
	}
	if len(inv.Targets) != 1 || inv.Targets[0].Name != "dev-31" || inv.Targets[0].Port != e.srv.Port || inv.Targets[0].User != "nav" {
		t.Fatalf("targets %+v\n%s", inv.Targets, b)
	}
	if r := inv.Discovery.Networks["default"]; strings.Join(r.Ranges, ",") != "127.0.0.1" || r.Timing != "aggressive" {
		t.Errorf("network %+v", r)
	}
	if strings.Contains(string(b), "s3cret") {
		t.Error("secret written to navigator.yaml")
	}
	// Host key trusted in the site's own known_hosts, so the first
	// collect logged in, and its result is the day0 baseline.
	if kh, err := os.ReadFile(filepath.Join(dir, "known_hosts")); err != nil || !strings.Contains(string(kh), "127.0.0.1]:"+fmt.Sprint(e.srv.Port)) {
		t.Errorf("known_hosts: %v %s", err, kh)
	}
	if e.srv.Execs() == 0 {
		t.Errorf("first collect ran nothing\n%s", stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "baselines", "day0.json")); err != nil {
		t.Errorf("no day0 baseline: %v\n%s", err, stderr)
	}
	if c, _ := ws.Context(); c.Project != "acme" || c.Site != "hq" {
		t.Errorf("context %+v", c)
	}
	a, err := os.ReadFile(answers)
	if err != nil || strings.Contains(string(a), "s3cret") || !strings.Contains(string(a), "keyring:snmp-ro") {
		t.Fatalf("answers file: %v\n%s", err, a)
	}

	// Replaying the answers for another project asks nothing and
	// writes the same site.
	e.script = nil
	ans, err := setup.Load(answers)
	if err != nil {
		t.Fatal(err)
	}
	ans.Project, ans.Collect = "globex", setup.Ptr(false)
	if err := ans.Save(answers); err != nil {
		t.Fatal(err)
	}
	stderr, err = e.run(t, "init", "--answers", answers)
	if err != nil {
		t.Fatalf("replay: %v\n%s", err, stderr)
	}
	g, _ := ws.Project("globex")
	b2, err := os.ReadFile(filepath.Join(ws.SiteDir(g, "hq"), "navigator.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	inv2, err := inventory.Parse(b2)
	if err != nil || len(inv2.Targets) != 1 || inv2.Access["snmp"].Credentials != "keyring:snmp-ro" {
		t.Fatalf("replayed inventory: %v\n%s", err, b2)
	}
	if _, err := os.Stat(filepath.Join(ws.SiteDir(g, "hq"), "known_hosts")); err != nil {
		t.Errorf("replay did not trust the host key the first run trusted: %v", err)
	}
	// The same site twice is refused, pointing at --edit.
	if _, err := e.run(t, "init", "--answers", answers); err == nil || !strings.Contains(err.Error(), "--edit") {
		t.Errorf("second replay: %v", err)
	}
}

func TestInitEditKeepsHandEdits(t *testing.T) {
	e := newInitEnv(t)
	e.script = e.createScript()
	e.script.answers["collect"] = "false"
	if stderr, err := e.run(t, "init"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	ws := &workspace.Workspace{Root: e.state}
	p, _ := ws.Project("acme")
	path := filepath.Join(ws.SiteDir(p, "hq"), "navigator.yaml")
	b, _ := os.ReadFile(path)
	// A hand edit: a comment and a timeout on the linux profile.
	hand := strings.Replace(string(b), "  linux:\n", "  # my note about linux\n  linux:\n    timeout: 45s\n", 1)
	if err := os.WriteFile(path, []byte(hand), 0o600); err != nil {
		t.Fatal(err)
	}

	e.script = &scriptAsker{
		answers: map[string]string{
			"edit.device": "linux", "linux.user": "ops", "linux.credentials": "file", "linux.credentials.file": e.keyF,
			"linux.become_credentials": "password", "edit.save": "true", "collect": "false",
		},
		queue: map[string][]string{"edit.menu": {"device", "remove-device", "remove-targets", "done"}},
		multi: map[string][]string{"edit.remove-targets": {"dev-31"}, "edit.remove-device": {"snmp"}},
	}
	stderr, err := e.run(t, "init", "--edit")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	out, _ := os.ReadFile(path)
	inv, err := inventory.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	l := inv.Access["linux"]
	if l.User != "ops" || l.BecomeCredentials != "password" || l.Timeout.String() != "45s" {
		t.Errorf("linux profile %+v", l)
	}
	if _, ok := inv.Access["snmp"]; ok || len(inv.Targets) != 0 {
		t.Errorf("snmp profile or target left:\n%s", out)
	}
	if !strings.Contains(string(out), "  # my note about linux\n") {
		t.Errorf("hand comment lost:\n%s", out)
	}
	if !strings.Contains(stderr, "-     user: nav") || !strings.Contains(stderr, "+     user: ops") {
		t.Errorf("no diff shown:\n%s", stderr)
	}
	// The rest of the file is as it was: only the edited lines differ.
	for _, keep := range []string{"# Navigator inventory, started by nav init", "    timeout: 45s\n", "    # port: 22\n", "# drift:\n", "ranges: [127.0.0.1]"} {
		if !strings.Contains(string(out), keep) {
			t.Errorf("lost %q:\n%s", keep, out)
		}
	}

	// The same change from an answers file.
	e.script = nil
	ans := filepath.Join(t.TempDir(), "edit.yaml")
	if err := os.WriteFile(ans, []byte("project: acme\nsite: hq\ndevices:\n  linux:\n    user: root\n    credentials: agent\nranges: [127.0.0.1, 10.9.0.0/24]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stderr, err := e.run(t, "init", "--edit", "--answers", ans); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	out, _ = os.ReadFile(path)
	inv, _ = inventory.Parse(out)
	if inv.Access["linux"].User != "root" || inv.Access["linux"].Credentials != "agent" || len(inv.Discovery.Networks["default"].Ranges) != 2 {
		t.Errorf("after answers:\n%s", out)
	}
}

func TestInitNeedsTerminalOrAnswers(t *testing.T) {
	e := newInitEnv(t)
	if _, err := e.run(t, "init"); err == nil || !strings.Contains(err.Error(), "--answers") {
		t.Fatalf("err = %v", err)
	}
}

// Devices that announce themselves from outside the swept ranges (MikroTik
// MNDP crosses the whole segment) must never become init targets.
func TestInRanges(t *testing.T) {
	ranges, err := discovery.ParseScope([]string{"10.0.10.87", "10.0.10.2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addrs []string
		want  bool
	}{
		{[]string{"10.0.10.2"}, true},
		{[]string{"192.168.88.1", "10.0.10.87"}, true},
		{[]string{"10.0.10.1"}, false},
		{nil, false},
	} {
		if got := inRanges(ranges, discovery.Candidate{Addresses: tc.addrs}); got != tc.want {
			t.Errorf("inRanges(%v) = %v, want %v", tc.addrs, got, tc.want)
		}
	}
}
