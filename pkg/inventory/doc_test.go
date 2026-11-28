package inventory

import (
	"strings"
	"testing"
)

const docSrc = `# Header comment.
defaults:
  transport: ssh                     # local, ssh, api
  # user: admin                      # SSH user

access:
  linux:
    match: {platform: linux}
    user: john
    credentials: file:~/.ssh/id_ed25519   # key login
    # become_credentials: password   # sudo: password or keyring
    # discover: false

  # routeros-api:                    # commented example
  #   transport: api

targets:
  # ---- Linux
  - name: navdev
    kind: host
    platform: linux
    address: 10.0.10.87
    vars: {sudo: true}
  # Added by nav discover on 2026-11-01, seen by sweep
  - name: old
    kind: host
    platform: linux
    address: 10.0.10.9

# discovery:
#   networks: {}
`

func mustDoc(t *testing.T, src string) *Doc {
	t.Helper()
	d, err := NewDoc([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDocSetInPlaceKeepsComment(t *testing.T) {
	d := mustDoc(t, docSrc)
	if err := d.Set([]string{"access", "linux", "user"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.Set([]string{"access", "linux", "credentials"}, "keyring:linux"); err != nil {
		t.Fatal(err)
	}
	got := string(d.Bytes())
	want := strings.Replace(docSrc, "    user: john\n", "    user: admin\n", 1)
	want = strings.Replace(want, "    credentials: file:~/.ssh/id_ed25519   # key login", "    credentials: keyring:linux            # key login", 1)
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDocSetUncommentsOption(t *testing.T) {
	d := mustDoc(t, docSrc)
	if err := d.Set([]string{"access", "linux", "become_credentials"}, "keyring:linux-sudo"); err != nil {
		t.Fatal(err)
	}
	got := string(d.Bytes())
	if !strings.Contains(got, "    become_credentials: keyring:linux-sudo   # sudo: password or keyring\n") {
		t.Fatalf("not uncommented:\n%s", got)
	}
	if strings.Count(got, "become_credentials") != 1 {
		t.Fatalf("repeated:\n%s", got)
	}
}

func TestDocSetAddsNestedAndRoot(t *testing.T) {
	d := mustDoc(t, docSrc)
	if err := d.Set([]string{"access", "linux", "vars", "sudo"}, "true"); err != nil {
		t.Fatal(err)
	}
	if err := d.Set([]string{"discovery", "networks", "default", "ranges"}, FlowList([]string{"10.0.10.0/24"})); err != nil {
		t.Fatal(err)
	}
	if err := d.Set([]string{"targets", "x"}, "1"); err == nil {
		t.Fatal("set inside a list should fail")
	}
	got := string(d.Bytes())
	inv, err := Parse([]byte(got))
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if inv.Access["linux"].Vars["sudo"] != true {
		t.Fatalf("vars.sudo not set:\n%s", got)
	}
	if r := inv.Discovery.Networks["default"].Ranges; len(r) != 1 || r[0] != "10.0.10.0/24" {
		t.Fatalf("ranges = %v\n%s", r, got)
	}
	if !strings.Contains(got, "discovery:\n  networks:\n    default:\n      ranges: [10.0.10.0/24]\n# discovery:\n") {
		t.Fatalf("discovery not placed above its commented-out example:\n%s", got)
	}
	// The commented-out example and the header stay.
	for _, keep := range []string{"# Header comment.", "  # routeros-api:                    # commented example", "# discovery:\n#   networks: {}"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("lost %q:\n%s", keep, got)
		}
	}
	// vars goes inside linux, before the commented example.
	if i, j := strings.Index(got, "    vars:\n      sudo: true"), strings.Index(got, "  # routeros-api"); i < 0 || i > j {
		t.Fatalf("vars misplaced:\n%s", got)
	}
}

func TestDocFlowMappingBecomesBlock(t *testing.T) {
	src := "access:\n  snmp:\n    transport: snmp\n    vars: {snmp_version: 2c}\ntargets: []\n"
	d := mustDoc(t, src)
	if err := d.Set([]string{"access", "snmp", "vars", "snmp_user"}, "nav-ro"); err != nil {
		t.Fatal(err)
	}
	want := "access:\n  snmp:\n    transport: snmp\n    vars:\n      snmp_version: 2c\n      snmp_user: nav-ro\ntargets: []\n"
	if got := string(d.Bytes()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestDocCommentOutAndDelete(t *testing.T) {
	d := mustDoc(t, docSrc)
	if err := d.CommentOut("access", "linux", "user"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(d.Bytes()), "    # user: john\n") {
		t.Fatalf("not commented:\n%s", d.Bytes())
	}
	if err := d.SetBlock([]string{"access", "snmp"}, "snmp:\n  transport: snmp\n  credentials: keyring:snmp"); err != nil {
		t.Fatal(err)
	}
	if err := d.Delete("access", "linux"); err != nil {
		t.Fatal(err)
	}
	inv, err := Parse(d.Bytes())
	if err != nil {
		t.Fatalf("%v\n%s", err, d.Bytes())
	}
	if _, ok := inv.Access["linux"]; ok || inv.Access["snmp"].Credentials != "keyring:snmp" {
		t.Fatalf("access = %+v\n%s", inv.Access, d.Bytes())
	}
}

func TestDocRemoveTargets(t *testing.T) {
	d := mustDoc(t, docSrc)
	got, err := d.RemoveTargets([]string{"old", "missing"})
	if err != nil || len(got) != 1 {
		t.Fatalf("removed %v, %v", got, err)
	}
	out := string(d.Bytes())
	if strings.Contains(out, "old") || strings.Contains(out, "Added by nav") {
		t.Fatalf("old target left:\n%s", out)
	}
	if !strings.Contains(out, "  # ---- Linux\n  - name: navdev") || !strings.Contains(out, "    vars: {sudo: true}\n\n# discovery:") {
		t.Fatalf("neighbours changed:\n%s", out)
	}
}

func TestDocCRLF(t *testing.T) {
	d := mustDoc(t, "defaults:\r\n  transport: ssh\r\n")
	if err := d.Set([]string{"defaults", "transport"}, "local"); err != nil {
		t.Fatal(err)
	}
	if got := string(d.Bytes()); got != "defaults:\r\n  transport: local\r\n" {
		t.Fatalf("got %q", got)
	}
}

func TestDocDeleteKeepsCommentsAbove(t *testing.T) {
	src := "access:\n  a:\n    user: x\n\n  # Every profile option:\n  #   <name>:\n  b:\n    user: y\n  # C " + NavNote + ": nav wrote this.\n  c:\n    user: z\n"
	d := mustDoc(t, src)
	if err := d.Delete("access", "b"); err != nil {
		t.Fatal(err)
	}
	if err := d.Delete("access", "c"); err != nil {
		t.Fatal(err)
	}
	want := "access:\n  a:\n    user: x\n\n  # Every profile option:\n  #   <name>:\n"
	if got := string(d.Bytes()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
