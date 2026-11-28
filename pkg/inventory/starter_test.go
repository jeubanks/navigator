package inventory

import (
	"strings"
	"testing"
)

func TestStarter(t *testing.T) {
	src := Starter(StarterOptions{Network: "home", Scope: []string{"10.0.10.0/24"}, Ranges: []string{"auto"}, Timing: "cautious", Date: "2026-11-28"})
	inv, err := Parse(src)
	if err != nil {
		t.Fatalf("starter does not parse: %v\n%s", err, src)
	}
	n := inv.Discovery.Networks["home"]
	if len(inv.Targets) != 0 || len(n.Scope) != 1 || n.Scope[0] != "10.0.10.0/24" || len(n.Ranges) != 0 || inv.Defaults.Transport != "ssh" {
		t.Errorf("starter = %+v", inv)
	}
	for _, opt := range []string{"become_credentials", "known_hosts", "snmp_priv_protocol", "tls_fingerprint", "kubeconfig", "fs_warn_pct", "# ranges: [auto]", "# timing: cautious", "snmp: [keyring:snmp-ro]", "ignore:"} {
		if !strings.Contains(string(src), opt) {
			t.Errorf("starter does not list %s", opt)
		}
	}
	out, err := AppendTargets(src, []Target{{Name: "sw1", Kind: KindSwitch, Platform: "routeros", Address: "10.0.10.2", Groups: []string{"discovered"}}}, [][]string{{"Added by nav discover"}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err = Parse(out)
	if err != nil || len(inv.Targets) != 1 || inv.Targets[0].Name != "sw1" || len(inv.Discovery.Networks["home"].Scope) != 1 {
		t.Fatalf("with a target: %+v, %v\n%s", inv, err, out)
	}
	if i, j := strings.Index(string(out), "- name: sw1"), strings.Index(string(out), "discovery:"); i < 0 || j < i {
		t.Errorf("target not under targets:\n%s", out)
	}
	// No scope: the network is there with everything commented out.
	if _, err := Parse(Starter(StarterOptions{})); err != nil {
		t.Errorf("empty starter: %v", err)
	}
}

func TestDiscoveryRangesTiming(t *testing.T) {
	ok := "discovery:\n  networks:\n    lab:\n      ranges: [auto, 10.0.10.0/24, 10.0.10.1-50, 10.0.10.1-10.0.10.9, 10.0.10.7]\n      timing: cautious\n"
	inv, err := Parse([]byte(ok))
	if err != nil || len(inv.Discovery.Networks["lab"].Ranges) != 5 {
		t.Fatalf("%+v %v", inv, err)
	}
	for _, bad := range []string{
		"discovery:\n  networks:\n    lab:\n      ranges: [printer]\n",
		"discovery:\n  networks:\n    lab:\n      ranges: [10.0.10.1-x]\n",
		"discovery:\n  networks:\n    lab:\n      timing: ludicrous\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
