package linux

import (
	"reflect"
	"testing"
)

func TestParseBlockDevicesOldLsblk(t *testing.T) {
	// util-linux before 2.33 prints every value as a string.
	devs, err := parseBlockDevices(`{"blockdevices": [
	  {"name":"sda","kname":"sda","pkname":null,"type":"disk","size":"256060514304","rota":"1","ro":"0","model":"ST256","serial":null,"tran":"sata","fstype":null,"mountpoint":null,
	   "children":[{"name":"sda1","kname":"sda1","type":"part","size":"256059465728","rota":"1","ro":"0","fstype":"ext4","mountpoint":"/"}]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"name": "sda", "type": "disk", "size_bytes": int64(256060514304), "rotational": true, "readonly": false, "model": "ST256", "transport": "sata"},
		{"name": "sda1", "type": "part", "size_bytes": int64(256059465728), "rotational": true, "readonly": false, "parent": "sda", "fstype": "ext4", "mountpoint": "/"},
	}
	if !reflect.DeepEqual(devs, want) {
		t.Errorf("got %#v", devs)
	}
}

func TestParseFirewalld(t *testing.T) {
	got := parseFirewalld(`public (active)
  target: default
  icmp-block-inversion: no
  interfaces: ens18 ens19
  sources: 
  services: cockpit dhcpv6-client ssh
  ports: 9100/tcp 8443/tcp
  protocols: 
  forward: yes
  masquerade: no
  forward-ports: 
  source-ports: 
  icmp-blocks: 
  rich rules: 
	rule family="ipv4" source address="10.0.0.0/8" service name="http" accept
	rule family="ipv4" source address="192.0.2.1" drop
`)
	want := map[string]any{
		"zone": "public", "target": "default",
		"interfaces": []string{"ens18", "ens19"}, "sources": []string{},
		"services": []string{"cockpit", "dhcpv6-client", "ssh"}, "ports": []string{"9100/tcp", "8443/tcp"},
		"protocols": []string{}, "masquerade": false, "forward_ports": []string{}, "source_ports": []string{},
		"rich_rules": 2,
	}
	for k, v := range want {
		if g := got[k]; !reflect.DeepEqual(g, v) {
			t.Errorf("%s = %#v, want %#v", k, g, v)
		}
	}
}

func TestParseNft(t *testing.T) {
	got, err := parseNft(`{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"table": {"family": "inet", "name": "filter", "handle": 1}}, {"chain": {"family": "inet", "table": "filter", "name": "input"}}, {"rule": {"family": "inet", "chain": "input"}}, {"rule": {"family": "inet", "chain": "input"}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"tables": []string{"inet filter"}, "chains": 1, "rules": 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestOSFamily(t *testing.T) {
	for in, want := range map[string]string{
		"ID=rocky\nID_LIKE=\"rhel centos fedora\"": "rhel",
		"ID=almalinux":                                "rhel",
		"ID=ubuntu\nID_LIKE=debian":                   "debian",
		"ID=pop\nID_LIKE=\"ubuntu debian\"":           "debian",
		"ID=opensuse-leap\nID_LIKE=\"suse opensuse\"": "suse",
		"ID=nixos": "nixos",
	} {
		if got := osFamily(parseOSRelease(in)); got != want {
			t.Errorf("%q: family %q, want %q", in, got, want)
		}
	}
}

func TestParseCountMissingTool(t *testing.T) {
	_, err := parseCount(output{stdout: "0\n", stderr: "sh: rpm: command not found\n"}, CmdPackagesRPM)
	if err == nil {
		t.Error("want an error when the package tool is missing")
	}
	n, err := parseCount(output{stdout: "42\n", code: 0}, CmdPackagesRPM)
	if err != nil || n != 42 {
		t.Errorf("got %d, %v", n, err)
	}
}

func TestUnescapeMount(t *testing.T) {
	if got := unescapeMount(`/mnt/my\040disk`); got != "/mnt/my disk" {
		t.Errorf("got %q", got)
	}
	if got := unescapeMount(`/a\\b\0`); got != `/a\\b\0` {
		t.Errorf("got %q", got)
	}
}

func TestParseListening(t *testing.T) {
	got := parseListening(`tcp LISTEN 0 128 [fe80::1%eth0]:8080 [::]:* users:(("app",pid=9,fd=3))
udp UNCONN 0 0 *:5353 *:*
`)
	want := []map[string]any{
		{"proto": "udp", "address": "*", "port": 5353},
		{"proto": "tcp", "address": "fe80::1%eth0", "port": 8080, "process": "app"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestParseServicesBullets(t *testing.T) {
	got := parseServices("● foo.service loaded failed failed Foo\nbar.service loaded active running Bar\n", "")
	if !reflect.DeepEqual(got["failed"], []string{"foo"}) || got["running"] != 1 {
		t.Errorf("got %v", got)
	}
}
