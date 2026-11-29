package inventory

import (
	"fmt"
	"strings"
	"testing"
)

const accessYAML = `
defaults:
  transport: ssh
  user: admin
  credentials: keyring:default-ssh
access:
  linux:
    match: {platform: linux}
    user: ops
    credentials: agent
    become_credentials: keyring:sudo
    vars: {sudo: true, mem_warn_pct: 15}
  linux-lab:
    match: {platform: linux, groups: [lab]}
    credentials: keyring:lab
    timeout: 45s
  routeros-ssh:
    match: {platform: routeros}
    transport: ssh
    user: nav-ro
    credentials: file:~/.ssh/nav
  routeros-api:
    match: {platform: routeros}
    transport: api
    user: nav-api
    credentials: keyring:ros-api
    vars: {tls_insecure: true}
  snmp-ro:
    match: {platform: snmp}
    transport: snmp
    credentials: keyring:snmp-ro
    discover: true
  switches:
    match: {kind: switch}
    timeout: 20s
  breakglass:
    user: root
    credentials: password
targets:
  - {name: web-1, kind: host, platform: linux, address: 10.0.0.1}
  - {name: lab-1, kind: host, platform: linux, address: 10.0.0.2, groups: [lab], vars: {mem_warn_pct: 5}}
  - {name: odd-1, kind: host, platform: linux, address: 10.0.0.3, user: special, access: breakglass}
  - {name: sw-1, kind: switch, platform: routeros, address: 10.0.0.4, groups: [lab]}
  - {name: sw-2, kind: switch, platform: routeros, address: 10.0.0.5, transport: api}
  - {name: sw-3, kind: switch, platform: snmp, address: 10.0.0.6}
  - {name: sw-4, kind: switch, platform: ios, address: 10.0.0.7, transport: snmp, credentials: keyring:ios}
  - {name: misc, kind: host, platform: freebsd, address: 10.0.0.8}
`

func target(t *testing.T, inv *Inventory, name string) Target {
	t.Helper()
	for _, x := range inv.Targets {
		if x.Name == name {
			return x
		}
	}
	t.Fatalf("no target %s", name)
	return Target{}
}

func TestAccessProfilesPrecedence(t *testing.T) {
	inv, err := Parse([]byte(accessYAML))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		target, field, want, from string
		get                       func(Target) string
	}{
		{"web-1", "user", "ops", "access linux (platform linux)", func(x Target) string { return x.User }},
		{"web-1", "credentials", "agent", "access linux (platform linux)", func(x Target) string { return x.Credentials }},
		{"web-1", "transport", "ssh", "defaults", func(x Target) string { return x.Transport }},
		{"web-1", "become_credentials", "keyring:sudo", "access linux (platform linux)", func(x Target) string { return x.BecomeCredentials }},
		// group profile beats platform profile; target var beats both.
		{"lab-1", "credentials", "keyring:lab", "access linux-lab (group lab, platform linux)", func(x Target) string { return x.Credentials }},
		{"lab-1", "user", "ops", "access linux (platform linux)", func(x Target) string { return x.User }},
		{"lab-1", "vars.mem_warn_pct", "5", "target", func(x Target) string { return str(x.Vars["mem_warn_pct"]) }},
		{"lab-1", "vars.sudo", "true", "access linux (platform linux)", func(x Target) string { return str(x.Vars["sudo"]) }},
		{"lab-1", "timeout", "45s", "access linux-lab (group lab, platform linux)", func(x Target) string { return x.Timeout.String() }},
		// named profile beats matched ones; the target's own user wins.
		{"odd-1", "credentials", "password", "access breakglass (target access)", func(x Target) string { return x.Credentials }},
		{"odd-1", "user", "special", "target", func(x Target) string { return x.User }},
		// transport binds: sw-1 is ssh (defaults) so routeros-ssh applies,
		// sw-2 says api so routeros-api applies.
		{"sw-1", "user", "nav-ro", "access routeros-ssh (platform routeros)", func(x Target) string { return x.User }},
		{"sw-2", "user", "nav-api", "access routeros-api (platform routeros)", func(x Target) string { return x.User }},
		{"sw-2", "vars.tls_insecure", "true", "access routeros-api (platform routeros)", func(x Target) string { return str(x.Vars["tls_insecure"]) }},
		{"sw-1", "timeout", "20s", "access switches (kind switch)", func(x Target) string { return x.Timeout.String() }},
		// SNMP: community from the snmp profile, never the SSH defaults.
		{"sw-3", "transport", "snmp", "access snmp-ro (platform snmp)", func(x Target) string { return x.Transport }},
		{"sw-3", "credentials", "keyring:snmp-ro", "access snmp-ro (platform snmp)", func(x Target) string { return x.Credentials }},
		{"sw-3", "user", "", "", func(x Target) string { return x.User }},
		{"sw-4", "credentials", "keyring:ios", "target", func(x Target) string { return x.Credentials }},
		{"sw-4", "user", "", "", func(x Target) string { return x.User }},
		{"misc", "credentials", "keyring:default-ssh", "defaults", func(x Target) string { return x.Credentials }},
	}
	for _, c := range cases {
		x := target(t, inv, c.target)
		if got := c.get(x); got != c.want || x.Origins[c.field] != c.from {
			t.Errorf("%s %s = %q from %q, want %q from %q", c.target, c.field, got, x.Origins[c.field], c.want, c.from)
		}
	}
	if got := inv.ProfilesFor(target(t, inv, "sw-2")); strings.Join(got, ",") != "routeros-api,switches" {
		t.Errorf("profiles for sw-2 = %v", got)
	}
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// An SSH password in a profile without transport never goes to an SNMP
// target, even when its group matches.
func TestAccessSNMPNeverInheritsSSH(t *testing.T) {
	inv, err := Parse([]byte(`
access:
  lab:
    match: {groups: [lab]}
    user: ops
    credentials: keyring:ssh-pass
    port: 2222
    vars: {snmp_priv_credentials: keyring:x, snmp_retries: 4}
targets:
  - {name: sw, kind: switch, platform: snmp, address: 10.0.0.1, groups: [lab]}
`))
	if err != nil {
		t.Fatal(err)
	}
	sw := inv.Targets[0]
	if sw.Credentials != "" || sw.User != "" || sw.Port != 0 || sw.Vars["snmp_priv_credentials"] != nil {
		t.Errorf("SNMP target inherited SSH login: %+v", sw)
	}
	if sw.Vars["snmp_retries"] != 4 {
		t.Errorf("non-secret var not applied: %v", sw.Vars)
	}
}

func TestAccessErrors(t *testing.T) {
	for name, y := range map[string]string{
		"conflict": `
access:
  a: {match: {platform: linux}, user: one}
  b: {match: {platform: linux}, user: two}
targets: [{name: x, kind: host, platform: linux, address: 10.0.0.1}]`,
		"transports without a default": `
access:
  a: {match: {platform: routeros}, transport: ssh}
  b: {match: {platform: routeros}, transport: api}
targets: [{name: x, kind: switch, platform: routeros, address: 10.0.0.1}]`,
		"unknown": `targets: [{name: x, kind: host, access: nope}]`,
		"plaintext": `
access:
  a: {credentials: hunter2}`,
		"plaintext var": `
access:
  a: {vars: {snmp_priv_credentials: hunter2}}`,
		"discover needs match": `
access:
  a: {discover: true, credentials: agent}`,
		"bad kind": `
access:
  a: {match: {kind: router}}`,
		"discovery unknown": `
discovery:
  credentials:
    linux: [access:nope]`,
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Same tier, same value: no conflict.
	if _, err := Parse([]byte(`
access:
  a: {match: {platform: linux}, user: one}
  b: {match: {platform: linux}, user: one}
targets: [{name: x, kind: host, platform: linux, address: 10.0.0.1}]`)); err != nil {
		t.Error(err)
	}
}

func TestMinimizeAndDiscoverProfiles(t *testing.T) {
	inv, err := Parse([]byte(accessYAML + `
discovery:
  credentials:
    linux: [access:linux, keyring:other]
`))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Discovery.Credentials["linux"][0].Access != "linux" || inv.Discovery.Credentials["linux"][1].Credentials != "keyring:other" {
		t.Errorf("logins = %+v", inv.Discovery.Credentials["linux"])
	}
	// A proposal logged in with the profile that matches it anyway
	// is written without any login fields.
	p := Target{Name: "new", Kind: KindHost, Platform: "linux", Address: "10.0.0.9", Access: []string{"linux"}, Groups: []string{"discovered"}}
	m := inv.Minimize(p)
	if len(m.Access) != 0 || m.Credentials != "" || m.User != "" {
		t.Errorf("minimized = %+v", m)
	}
	// Credentials the profile does not give stay.
	p = Target{Name: "new", Kind: KindHost, Platform: "linux", Address: "10.0.0.9", Credentials: "keyring:other", User: "ops"}
	m = inv.Minimize(p)
	if m.Credentials != "keyring:other" || m.User != "" {
		t.Errorf("minimized = %+v", m)
	}
	// breakglass is not matched automatically, so access stays.
	p = Target{Name: "new", Kind: KindHost, Platform: "linux", Address: "10.0.0.9", Access: []string{"breakglass"}}
	if m = inv.Minimize(p); len(m.Access) != 1 {
		t.Errorf("minimized = %+v", m)
	}
	if got := inv.DiscoverProfiles(Target{Kind: KindSwitch, Platform: "snmp"}); len(got) != 1 || got[0] != "snmp-ro" {
		t.Errorf("discover profiles = %v", got)
	}
	if got := inv.DiscoverProfiles(Target{Kind: KindHost, Platform: "linux"}); len(got) != 0 {
		t.Errorf("linux has no discover profile: %v", got)
	}
	refs, names := inv.SNMPDiscoverRefs()
	if len(refs) != 1 || refs[0] != "keyring:snmp-ro" || names[0] != "snmp-ro" {
		t.Errorf("snmp refs = %v %v", refs, names)
	}
}

// A remote target with no transport anywhere goes over SSH, and profiles
// bound to ssh then apply to it.
func TestRemoteAddressDefaultsToSSH(t *testing.T) {
	inv, err := Parse([]byte(`
access:
  linux:
    match: {platform: linux}
    transport: ssh
    user: ops
targets:
  - {name: web-1, kind: host, platform: linux, address: 10.0.10.11}
  - {name: k8s, kind: cluster, platform: kubernetes, kubeconfig: ~/.kube/config}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Target{}
	for _, tg := range inv.Targets {
		got[tg.Name] = tg
	}
	if w := got["web-1"]; w.Transport != "ssh" || w.User != "ops" {
		t.Errorf("web-1: transport %q user %q, want ssh and ops", w.Transport, w.User)
	}
	if got["k8s"].Transport != "" {
		t.Errorf("cluster transport %q, want none", got["k8s"].Transport)
	}
	inv, err = Parse([]byte(`
targets:
  - {name: web-1, kind: host, platform: linux, address: 10.0.10.11}
  - {name: me, kind: host, platform: linux, address: localhost}
`))
	if err != nil {
		t.Fatal(err)
	}
	if me := inv.Targets[1]; me.Transport != "" {
		t.Errorf("localhost transport %q, want none (local)", me.Transport)
	}
	if w := inv.Targets[0]; w.Transport != "ssh" || w.Origins["transport"] != OriginRemoteSSH {
		t.Errorf("transport %q from %q", w.Transport, w.Origins["transport"])
	}
}
