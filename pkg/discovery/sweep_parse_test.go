package discovery

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseRanges(t *testing.T) {
	local := func() ([]LocalNet, error) {
		return []LocalNet{{Interface: "en0", Addr: netip.MustParseAddr("10.0.10.76"), Prefix: netip.MustParsePrefix("10.0.10.0/29")}}, nil
	}
	for _, tc := range []struct {
		spec      string
		n         int
		first     string
		last      string
		prefixes  string
		wantError string
	}{
		{spec: "10.0.10.0/24", n: 254, first: "10.0.10.1", last: "10.0.10.254", prefixes: "10.0.10.0/24"},
		{spec: "10.0.10.0/31", n: 2, first: "10.0.10.0", last: "10.0.10.1", prefixes: "10.0.10.0/31"},
		{spec: "10.0.10.5", n: 1, first: "10.0.10.5", last: "10.0.10.5", prefixes: "10.0.10.5/32"},
		{spec: "10.0.10.1-6", n: 6, first: "10.0.10.1", last: "10.0.10.6", prefixes: "10.0.10.1/32,10.0.10.2/31,10.0.10.4/31,10.0.10.6/32"},
		{spec: "10.0.10.250-10.0.11.3", n: 10, first: "10.0.10.250", last: "10.0.11.3", prefixes: "10.0.10.250/31,10.0.10.252/30,10.0.11.0/30"},
		{spec: "10.0.10.0-255", n: 256, prefixes: "10.0.10.0/24", first: "10.0.10.0", last: "10.0.10.255"},
		{spec: "auto", n: 6, first: "10.0.10.1", last: "10.0.10.6", prefixes: "10.0.10.0/29"},
		{spec: "10.0.0.0/8", wantError: "wider than a /16"},
		{spec: "2001:db8::/120", wantError: "only IPv4"},
		{spec: "10.0.10.9-3", wantError: "end is before start"},
		{spec: "10.0.10.1-300", wantError: "out of range"},
		{spec: "printer", wantError: "not an address"},
	} {
		rs, err := ParseRanges([]string{tc.spec}, local)
		if tc.wantError != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("%s: err = %v, want %q", tc.spec, err, tc.wantError)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.spec, err)
			continue
		}
		as := Addrs(rs, nil)
		if len(as) != tc.n || as[0].String() != tc.first || as[len(as)-1].String() != tc.last {
			t.Errorf("%s: %d addresses %v..%v", tc.spec, len(as), as[0], as[len(as)-1])
		}
		var ps []string
		for _, p := range Prefixes(rs) {
			ps = append(ps, p.String())
		}
		if got := strings.Join(ps, ","); got != tc.prefixes {
			t.Errorf("%s: prefixes %s, want %s", tc.spec, got, tc.prefixes)
		}
		// The prefixes hold exactly the swept addresses.
		sc := Prefixes(rs)
		for _, a := range as {
			if !sc.Contains(a.String()) {
				t.Errorf("%s: scope misses %s", tc.spec, a)
			}
		}
	}
	ignore, _ := ParseScope([]string{"10.0.10.3", "10.0.10.4/31"})
	rs, _ := ParseRanges([]string{"10.0.10.1-6", "10.0.10.2"}, nil)
	if got := Addrs(rs, ignore); len(got) != 3 || got[2].String() != "10.0.10.6" {
		t.Errorf("Addrs with ignore = %v", got)
	}
	if _, err := ParseRanges([]string{"auto"}, nil); err == nil {
		t.Error("auto without interfaces accepted")
	}
}

func TestParseNeighbors(t *testing.T) {
	want := []string{"10.0.0.1 02:00:00:00:00:01", "10.0.0.2 02:00:00:00:00:02"}
	for name, parse := range map[string]func(string) []NeighborEntry{
		"proc_net_arp.txt":  ParseProcNetARP,
		"arp_an_darwin.txt": ParseBSDARP,
		"arp_a_windows.txt": ParseWindowsARP,
	} {
		var got []string
		for _, e := range parse(readFixture(t, name)) {
			got = append(got, e.IP.String()+" "+e.MAC)
			if e.Interface == "" {
				t.Errorf("%s: %s has no interface", name, e.IP)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestParseGateway(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "proc_net_route.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for name, got := range map[string]netip.Addr{
		"linux":   ParseProcNetRoute(f),
		"darwin":  ParseBSDRoute(readFixture(t, "route_get_default_darwin.txt")),
		"windows": ParseWindowsRoute(readFixture(t, "route_print_windows.txt")),
	} {
		if got.String() != "10.0.0.1" {
			t.Errorf("%s gateway = %v", name, got)
		}
	}
	if ParseBSDRoute("route: writing to routing socket: not in table").IsValid() {
		t.Error("gateway from an error")
	}
}

func TestParseHTTP(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTP/1.1 200 OK\r\nServer: mikrotik routeros 7 webfig\r\n\r\n<html><head><title>RouterOS router configuration page</title>": "mikrotik routeros 7 webfig; RouterOS router configuration page",
		"HTTP/1.0 401 Unauthorized\r\nContent-Type: text/html\r\n\r\n<script>var x;</script>":                                        "HTTP 401",
		"HTTP/1.1 200 OK\r\n\r\n<TITLE>\n  Printer &amp; Scanner\n</TITLE>":                                                          "Printer & Scanner",
		"SSH-2.0-OpenSSH_9.9\r\n": "",
	} {
		if got := parseHTTP(strings.NewReader(raw)); got != want {
			t.Errorf("parseHTTP(%.30q) = %q, want %q", raw, got, want)
		}
	}
}

func TestParseRangesAutoInterfaces(t *testing.T) {
	local := func() ([]LocalNet, error) {
		return []LocalNet{
			{Interface: "en0", Prefix: netip.MustParsePrefix("10.0.10.0/30")},
			{Interface: "en1", Prefix: netip.MustParsePrefix("10.0.10.0/30")}, // Wi-Fi on the same LAN
			{Interface: "en7", Prefix: netip.MustParsePrefix("192.168.88.0/30")},
		}, nil
	}
	rs, err := ParseRanges([]string{"auto"}, local)
	if err != nil || len(rs) != 2 || rs[0].From != "en0" || rs[1].From != "en7" || len(Addrs(rs, nil)) != 4 {
		t.Errorf("auto = %+v, %v", rs, err)
	}
	rs, err = ParseRanges([]string{"auto:en7"}, local)
	if err != nil || len(rs) != 1 || rs[0].Spec != "auto:en7" || Prefixes(rs).String() != "192.168.88.0/30" {
		t.Errorf("auto:en7 = %+v, %v", rs, err)
	}
	if _, err := ParseRanges([]string{"auto:utun3"}, local); err == nil || !strings.Contains(err.Error(), "no IPv4 subnet on interface utun3") {
		t.Errorf("auto:utun3: %v", err)
	}
}
