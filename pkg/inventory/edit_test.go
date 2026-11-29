package inventory

import (
	"strings"
	"testing"
)

func TestAppendTargets(t *testing.T) {
	src := `# Lab inventory.
defaults:
  transport: ssh

targets:
  - name: switch1
    kind: switch                       # aligned comment stays
    platform: routeros
    address: 10.0.10.2
  # - name: old
  #   kind: host

# Discovery settings.
discovery:
  ignore: [10.0.10.250]
`
	add := []Target{{
		Name: "Switch2", Kind: KindSwitch, Platform: "routeros", Address: "10.0.10.3",
		Groups: []string{"discovered"}, Labels: map[string]string{"discovered.by": "switch1", "discovered.at": "2026-11-28"},
	}}
	out, err := AppendTargets([]byte(src), add, [][]string{{"Added by nav discover: seen by switch1 sfp-sfpplus1"}})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	want := `# Lab inventory.
defaults:
  transport: ssh

targets:
  - name: switch1
    kind: switch                       # aligned comment stays
    platform: routeros
    address: 10.0.10.2

  # Added by nav discover: seen by switch1 sfp-sfpplus1
  - name: Switch2
    kind: switch
    platform: routeros
    address: 10.0.10.3
    # credentials: keyring:<name>   # nav has not logged in; set before use
    groups: [discovered]
    labels: {discovered.at: "2026-11-28", discovered.by: switch1}

  # - name: old
  #   kind: host

# Discovery settings.
discovery:
  ignore: [10.0.10.250]
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	inv, err := Parse(out)
	if err != nil || len(inv.Targets) != 2 || inv.Targets[1].Labels["discovered.at"] != "2026-11-28" {
		t.Fatalf("parse: %v %+v", err, inv)
	}

	// targets last in the file, no trailing newline, four-space items.
	out, err = AppendTargets([]byte("targets:\n    - name: a\n      kind: host"), add[:1], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "      kind: host\n\n    - name: Switch2\n      kind: switch\n") {
		t.Errorf("indent:\n%s", out)
	}
	// No targets key, and an empty file.
	for _, src := range []string{"defaults:\n  user: x\n", ""} {
		out, err := AppendTargets([]byte(src), add[:1], nil)
		if err != nil {
			t.Fatal(err)
		}
		if inv, err := Parse(out); err != nil || len(inv.Targets) != 1 {
			t.Errorf("%q: %v\n%s", src, err, out)
		}
	}
	if _, err := AppendTargets([]byte("targets: [{name: a, kind: host}]\n"), add, nil); err == nil {
		t.Error("flow list accepted")
	}
}

func TestDiscoverySettings(t *testing.T) {
	inv, err := Parse([]byte(`targets: []
discovery:
  networks:
    lab: {scope: [10.0.10.0/24], depth: 2}
  credentials:
    routeros: [keyring:mikrotik-ro, {user: nav-ro, credentials: "file:~/.ssh/nav"}]
  ignore: [10.0.10.250, 10.0.20.0/28]
`))
	if err != nil {
		t.Fatal(err)
	}
	l := inv.Discovery.Credentials["routeros"]
	if len(l) != 2 || l[0].Credentials != "keyring:mikrotik-ro" || l[1].User != "nav-ro" {
		t.Errorf("credentials = %+v", l)
	}
	if n := inv.Discovery.Networks["lab"]; n.Depth != 2 || n.Scope[0] != "10.0.10.0/24" {
		t.Errorf("network = %+v", n)
	}
	if _, err := Parse([]byte("targets: []\ndiscovery:\n  ignore: [nope]\n")); err == nil {
		t.Error("bad ignore accepted")
	}
}

// A comment can carry text a device sent (an MNDP board name). A line
// break in it must not end the comment and smuggle in another target.
func TestAppendTargetsCommentInjection(t *testing.T) {
	add := []Target{{Name: "sw", Kind: KindSwitch, Platform: "mikrotik", Address: "10.0.10.9"}}
	evil := "Added by nav init: hAP\n  - name: rogue\n    address: 10.0.10.66\r    kind: host x\u0085y"
	out, err := AppendTargets([]byte("targets:\n"), add, [][]string{{evil}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Targets) != 1 || inv.Targets[0].Name != "sw" {
		t.Fatalf("comment text became YAML: %d targets\n%s", len(inv.Targets), out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "rogue") && !strings.HasPrefix(l, "  # Added by nav init") {
			t.Fatalf("comment not kept on one line:\n%s", out)
		}
	}
}

// A CRLF file keeps CRLF on every line, the new ones included: no bare
// "\n" and no mixed endings.
func TestAppendTargetsCRLF(t *testing.T) {
	for _, src := range []string{
		"defaults:\r\n  transport: ssh\r\ntargets:\r\n  - name: a\r\n    kind: host\r\n    address: 10.0.0.1\r\ndiscovery:\r\n  ignore: [10.0.0.9]\r\n",
		"defaults:\r\n  transport: ssh\r\n",
		"targets:\r\n  - name: a\r\n    kind: host\r\n    address: 10.0.0.1",
	} {
		out, err := AppendTargets([]byte(src), []Target{{Name: "b", Kind: KindHost, Address: "10.0.0.2"}}, [][]string{{"new"}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(out), "\n") != strings.Count(string(out), "\r\n") {
			t.Errorf("mixed line endings:\n%q", out)
		}
		inv, err := Parse(out)
		if err != nil || inv.Targets[len(inv.Targets)-1].Name != "b" {
			t.Errorf("%v %q", err, out)
		}
	}
	// An LF file stays LF.
	out, err := AppendTargets([]byte("targets:\n  - name: a\n    kind: host\n"), []Target{{Name: "b", Kind: KindHost}}, nil)
	if err != nil || strings.Contains(string(out), "\r") {
		t.Errorf("%v %q", err, out)
	}
}
