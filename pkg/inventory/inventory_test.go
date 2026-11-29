package inventory

import (
	"testing"
	"time"
)

const sample = `
defaults:
  transport: ssh
  user: admin
  timeout: 15s
targets:
  - name: web-1
    kind: host
    platform: linux
    address: 10.0.0.10
    groups: [web, lab]
    labels: {site: dc1, role: web}
  - name: leaf-1
    kind: switch
    platform: routeros
    address: 10.0.1.1
    transport: api
    groups: [leaf]
    labels: {site: dc1, role: leaf}
  - name: prod
    kind: cluster
    platform: kubernetes
    context: prod
    transport: kubeconfig
    labels: {site: dc2}
`

func TestParseAppliesDefaults(t *testing.T) {
	inv, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(inv.Targets); got != 3 {
		t.Fatalf("targets = %d, want 3", got)
	}
	if inv.Defaults.Timeout != 15*time.Second {
		t.Errorf("timeout = %v", inv.Defaults.Timeout)
	}
	web := inv.Find("web-1")
	if web.Transport != "ssh" || web.User != "admin" {
		t.Errorf("defaults not applied: %+v", web)
	}
	if leaf := inv.Find("leaf-1"); leaf.Transport != "api" {
		t.Errorf("explicit transport overridden: %q", leaf.Transport)
	}
	if got := inv.Groups(); len(got) != 3 || got[0] != "lab" {
		t.Errorf("groups = %v", got)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"no name":        "targets: [{kind: host}]",
		"bad kind":       "targets: [{name: a, kind: toaster}]",
		"duplicate":      "targets: [{name: a, kind: host}, {name: a, kind: host}]",
		"bad yaml":       "targets: [",
		"ssh no address": "defaults: {transport: ssh}\ntargets: [{name: a, kind: host}]",
		"bad port":       "targets: [{name: a, kind: host, address: h, transport: ssh, port: 70000}]",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestParseSSHSettings(t *testing.T) {
	inv, err := Parse([]byte(`
defaults:
  transport: ssh
  ssh:
    port: 2222
    known_hosts: [~/.ssh/known_hosts, /etc/ssh/ssh_known_hosts]
    connect_timeout: 5s
    keepalive: 1m
    max_sessions: 4
targets:
  - {name: a, kind: host, address: 10.0.0.1}
`))
	if err != nil {
		t.Fatal(err)
	}
	s := inv.Defaults.SSH
	if s.Port != 2222 || len(s.KnownHosts) != 2 || s.ConnectTimeout != 5*time.Second || s.KeepAlive != time.Minute || s.MaxSessions != 4 {
		t.Errorf("ssh settings = %+v", s)
	}
}

func TestSelect(t *testing.T) {
	inv, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		sel  Selection
		want []string
	}{
		{"all", Selection{}, []string{"web-1", "leaf-1", "prod"}},
		{"by name", Selection{Names: []string{"prod"}}, []string{"prod"}},
		{"by group", Selection{Groups: []string{"leaf", "web"}}, []string{"web-1", "leaf-1"}},
		{"by label", Selection{Labels: map[string]string{"site": "dc1", "role": "leaf"}}, []string{"leaf-1"}},
		{"by kind", Selection{Kinds: []Kind{KindCluster}}, []string{"prod"}},
		{"no match", Selection{Labels: map[string]string{"site": "dc9"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := inv.Select(c.sel)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %d targets, want %v", len(got), c.want)
			}
			for i := range got {
				if got[i].Name != c.want[i] {
					t.Errorf("got[%d] = %s, want %s", i, got[i].Name, c.want[i])
				}
			}
		})
	}
	if _, err := inv.Select(Selection{Names: []string{"nope"}}); err == nil {
		t.Error("expected error for unknown target")
	}
}

func TestParseLabels(t *testing.T) {
	got, err := ParseLabels("site=dc1, role = leaf")
	if err != nil {
		t.Fatal(err)
	}
	if got["site"] != "dc1" || got["role"] != "leaf" {
		t.Errorf("got %v", got)
	}
	if _, err := ParseLabels("oops"); err == nil {
		t.Error("expected error")
	}
	if got, _ := ParseLabels(""); len(got) != 0 {
		t.Errorf("empty selector gave %v", got)
	}
}

func TestParseSNMPTargets(t *testing.T) {
	inv, err := Parse([]byte(`
defaults:
  transport: ssh
  user: admin
  credentials: keyring:ssh-admin
targets:
  - name: sw-a
    kind: switch
    platform: snmp
    address: 10.0.2.1
    credentials: keyring:snmp-ro
  - name: sw-b
    kind: switch
    platform: ios
    transport: snmp
    address: 10.0.2.2
`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := inv.Find("sw-a"), inv.Find("sw-b")
	if a.Transport != "snmp" || a.Credentials != "keyring:snmp-ro" || a.User != "" {
		t.Errorf("sw-a = %+v", a)
	}
	// SSH defaults must never become an SNMP community.
	if b.Transport != "snmp" || b.Credentials != "" || b.User != "" {
		t.Errorf("sw-b = %+v", b)
	}
	if _, err := Parse([]byte("targets: [{name: x, kind: switch, platform: snmp}]")); err == nil {
		t.Error("snmp target without address should fail")
	}
}
