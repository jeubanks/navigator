package setup

import (
	"os"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/modules/mikrotik"
	"github.com/jeubanks/navigator/modules/snmp"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

func specs() []module.SetupSpec {
	r := module.NewRegistry()
	for _, m := range []module.Module{linux.New(), mikrotik.New(), snmp.New()} {
		if err := r.Register(m); err != nil {
			panic(err)
		}
	}
	return r.SetupSpecs()
}

func spec(t *testing.T, typ string) module.SetupSpec {
	t.Helper()
	s, ok := Spec(specs(), typ)
	if !ok {
		t.Fatalf("no device type %s", typ)
	}
	return s
}

func TestSpecsOrder(t *testing.T) {
	var got []string
	for _, s := range specs() {
		got = append(got, s.Type)
	}
	if strings.Join(got, ",") != "linux,routeros,snmp" {
		t.Fatalf("order %v", got)
	}
	// A RouterOS device goes to the MikroTik type when it is ticked,
	// else to SNMP.
	if s, _ := TypeFor(specs(), "routeros"); s.Type != "routeros" {
		t.Fatalf("routeros claimed by %s", s.Type)
	}
	if s, _ := TypeFor(specs()[2:], "routeros"); s.Type != "snmp" {
		t.Fatalf("routeros without mikrotik claimed by %s", s.Type)
	}
}

func TestBuildProfileSkipsUnaskedAnswers(t *testing.T) {
	p, err := BuildProfile(spec(t, "snmp"), map[string]string{
		"vars.snmp_version": "2c", "credentials": "keyring:snmp", "vars.snmp_user": "left-over", DiscoverField: "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Transport != "snmp" || p.Credentials != "keyring:snmp" || !p.Discover || p.Vars["snmp_version"] != "2c" {
		t.Fatalf("profile %+v", p)
	}
	if _, ok := p.Vars["snmp_user"]; ok {
		t.Fatal("v3 user written for a v2c profile")
	}
	l, err := BuildProfile(spec(t, "linux"), map[string]string{"user": "john", "credentials": "agent", "vars.sudo": "true"})
	if err != nil {
		t.Fatal(err)
	}
	if l.Vars["sudo"] != true {
		t.Fatalf("sudo %#v", l.Vars["sudo"])
	}
	back := ProfileValues(spec(t, "linux"), l)
	if back["user"] != "john" || back["vars.sudo"] != "true" || back[DiscoverField] != "false" {
		t.Fatalf("values %v", back)
	}
}

func TestNewInventoryListsEveryOption(t *testing.T) {
	lin, _ := BuildProfile(spec(t, "linux"), map[string]string{"user": "john", "credentials": "keyring:linux", "become_credentials": "password"})
	sn, _ := BuildProfile(spec(t, "snmp"), map[string]string{"vars.snmp_version": "2c", "credentials": "keyring:snmp-community"})
	targets := []inventory.Target{
		NewTarget(spec(t, "linux"), "navdev", "10.0.10.87", "linux", 22),
		NewTarget(spec(t, "snmp"), "switch1", "10.0.10.2", "routeros", 22),
	}
	src, err := NewInventory(NewSite{
		Network: "default", Ranges: []string{"10.0.10.0/24"}, Timing: "cautious", Date: "2026-11-28",
		Profiles: []inventory.NamedProfile{{Name: "linux", Profile: lin}, {Name: "snmp", Profile: sn}},
		Targets:  targets, Comments: [][]string{{"Added by nav init"}, {"Added by nav init"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NAV_DUMP") != "" {
		t.Log("\n" + string(src))
	}
	inv, err := inventory.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	nd, sw := inv.Targets[0], inv.Targets[1]
	if nd.User != "john" || nd.Credentials != "keyring:linux" || nd.BecomeCredentials != "password" {
		t.Fatalf("navdev %+v", nd)
	}
	if sw.Transport != "snmp" || sw.Credentials != "keyring:snmp-community" || sw.Port != 0 || sw.User != "" {
		t.Fatalf("switch1 %+v", sw)
	}
	if n := inv.Discovery.Networks["default"]; n.Timing != "cautious" || len(n.Ranges) != 1 {
		t.Fatalf("network %+v", n)
	}
	for _, opt := range []string{"# port: 22", "# timeout: 30s", "# discover: false", "# become_credentials:", "snmp_priv_credentials", "# drift:", "kubeconfig:", "# credentials: from access linux"} {
		if !strings.Contains(string(src), opt) {
			t.Errorf("option %q not listed", opt)
		}
	}
	if strings.Contains(string(src), "address: 10.0.10.87\n    port: 22") {
		t.Error("default SSH port written")
	}
}

func TestApplyEditKeepsHandEdits(t *testing.T) {
	src, err := os.ReadFile("../../examples/inventory.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cur, err := inventory.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	ls := spec(t, "linux")
	vals := ProfileValues(ls, cur.Access["linux"])
	vals["user"] = "ops"
	vals["become_credentials"] = ""
	p, err := BuildProfile(ls, vals)
	if err != nil {
		t.Fatal(err)
	}
	sn, _ := BuildProfile(spec(t, "snmp"), map[string]string{"vars.snmp_version": "2c", "credentials": "env:SNMP_RO"})
	out, err := ApplyEdit(src, Edit{
		Profiles:   []ProfileEdit{{Name: "linux", Spec: ls, Profile: p}, {Name: "snmp-new", Spec: spec(t, "snmp"), Profile: sn}},
		Ranges:     []string{"10.0.10.0/24", "10.0.20.0/24"},
		AddTargets: []inventory.Target{NewTarget(ls, "web1", "10.0.10.30", "linux", 22)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("NAV_DUMP") != "" {
		t.Log("\n" + string(out))
	}
	inv, err := inventory.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Access["linux"].User != "ops" || inv.Access["linux"].BecomeCredentials != "" || inv.Access["snmp-new"].Credentials != "env:SNMP_RO" {
		t.Fatalf("access %+v", inv.Access)
	}
	// Every line of the old file that was not about these changes is
	// still there, in order.
	changed := []string{"user:", "become_credentials:"}
	lines := strings.Split(string(out), "\n")
	j := 0
next:
	for _, l := range strings.Split(string(src), "\n") {
		for _, c := range changed {
			if strings.Contains(l, c) {
				continue next
			}
		}
		for j < len(lines) && lines[j] != l {
			j++
		}
		if j == len(lines) {
			t.Fatalf("line lost or moved: %q\n%s", l, out)
		}
	}
}

func TestExampleAnswersLoad(t *testing.T) {
	a, err := Load("../../examples/init-answers.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if a.Project != "acme" || a.Devices["snmp"].Values["vars.snmp_version"] != "2c" || a.Keep.Mode != KeepSupported || len(a.Targets) != 1 {
		t.Fatalf("answers %+v", a)
	}
	for typ, d := range a.Devices {
		if _, err := BuildProfile(spec(t, typ), d.Values); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	// Plain YAML booleans work as answers too.
	p := t.TempDir() + "/a.yaml"
	if err := os.WriteFile(p, []byte("project: x\ndevices:\n  linux: {discover: true, vars.sudo: false}\nkeep: [10.0.0.1]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := Load(p)
	if err != nil || b.Devices["linux"].Values["discover"] != "true" || !b.Keep.Wants("10.0.0.1", "") || b.Keep.Wants("10.0.0.2", "") {
		t.Fatalf("%+v %v", b, err)
	}
}
