package output

import (
	"reflect"
	"testing"
)

func TestFlattenFacts(t *testing.T) {
	got := FlattenFacts(map[string]any{
		"cpus": 4,
		"network": map[string]any{
			"interfaces": []map[string]any{{"name": "eth0", "mtu": 1500, "addresses": []string{"10.0.0.1/24", "fe80::1/64"}}},
			"bonds":      []map[string]any{},
		},
		"filesystems": []map[string]any{{"mountpoint": "/", "used_pct": 5.0}},
		"unavailable": map[string]string{"selinux": "missing"},
	})
	want := [][2]string{
		{"cpus", "4"},
		{"filesystems[/].mountpoint", "/"},
		{"filesystems[/].used_pct", "5"},
		{"network.bonds", "-"},
		{"network.interfaces[eth0].addresses", "10.0.0.1/24, fe80::1/64"},
		{"network.interfaces[eth0].mtu", "1500"},
		{"network.interfaces[eth0].name", "eth0"},
		{"unavailable.selinux", "missing"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}
