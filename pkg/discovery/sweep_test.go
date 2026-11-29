package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/discovery/mndp"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// listen serves every connection with fn on 127.0.0.1 and returns the
// port.
func listen(t *testing.T, fn func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); fn(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort is a local port nothing listens on, so connects are refused.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// fakeNet routes "addr:port" to local listeners; anything else to a
// listed host is refused, and unlisted hosts time out (no host there).
type fakeNet struct {
	routes  map[string]int // "192.0.2.10:22" -> local port
	up      map[string]bool
	refused int
	dials   atomic.Int64
}

func (f *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dials.Add(1)
	host, _, _ := net.SplitHostPort(addr)
	if p, ok := f.routes[addr]; ok {
		var d net.Dialer
		return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", p))
	}
	if f.up[host] {
		var d net.Dialer
		return d.DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", f.refused))
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSweep(t *testing.T) {
	sshPort := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")); time.Sleep(50 * time.Millisecond) })
	rosPort := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-ROSSSH\r\n")); time.Sleep(50 * time.Millisecond) })
	httpPort := listen(t, func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		if !strings.HasPrefix(string(buf[:n]), "GET / HTTP/1.0\r\n") {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nServer: lighttpd\r\n\r\n<title>NAS</title>"))
	})
	quiet := listen(t, func(c net.Conn) { time.Sleep(100 * time.Millisecond) })
	fn := &fakeNet{
		routes: map[string]int{
			"192.0.2.10:22":   sshPort, // a Linux host
			"192.0.2.11:22":   rosPort, // a RouterOS switch
			"192.0.2.11:8291": quiet,
			"192.0.2.12:80":   httpPort, // a NAS, web only
			"192.0.2.14:22":   sshPort,  // this machine
		},
		up:      map[string]bool{"192.0.2.10": true, "192.0.2.11": true, "192.0.2.12": true, "192.0.2.14": true},
		refused: closedPort(t),
	}
	// 192.0.2.13 answers nothing over TCP but is in the ARP table;
	// 192.0.2.15 and .16 are not there at all.
	arpReads := 0
	neighbors := func(context.Context) ([]NeighborEntry, error) {
		arpReads++
		return []NeighborEntry{
			{IP: netip.MustParseAddr("192.0.2.10"), MAC: "02:00:00:00:00:10", Interface: "en0"},
			{IP: netip.MustParseAddr("192.0.2.13"), MAC: "02:00:00:00:00:13", Interface: "en0"},
		}, nil
	}
	var snmpAsked []string
	var snmpMu sync.Mutex
	probe := func(_ context.Context, a netip.Addr, ref string, _ time.Duration) (*SNMPInfo, error) {
		snmpMu.Lock()
		snmpAsked = append(snmpAsked, a.String()+" "+ref)
		snmpMu.Unlock()
		if a.String() == "192.0.2.13" && ref == "env:GOOD" {
			return &SNMPInfo{Descr: "Acme L2 switch", ObjectID: "1.3.6.1.4.1.99999.1", Name: "acme-sw", Services: 2}, nil
		}
		return nil, nil
	}

	// A fake MikroTik answers the MNDP refresh, from an address that was
	// not swept.
	resp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Close() }()
	go func() {
		buf := make([]byte, 64)
		n, from, err := resp.ReadFrom(buf)
		if err != nil || n != 4 {
			return
		}
		_, _ = resp.WriteTo(mndp.Encode(mndp.Announcement{MAC: "02:00:00:00:00:11", Identity: "sw-core", Platform: "MikroTik", Version: "7.16 (stable)", Board: "CRS326-24G-2S+", IPv4: "192.0.2.11"}), from)
		_, _ = resp.WriteTo(mndp.Encode(mndp.Announcement{MAC: "02:00:00:00:00:aa", Identity: "sw-core", Board: "CRS326-24G-2S+", Interface: "vlan99"}), from)
		_, _ = resp.WriteTo(mndp.Encode(mndp.Announcement{MAC: "02:00:00:00:00:30", Identity: "far-ap", Board: "cAP ax", IPv4: "198.51.100.30"}), from)
	}()

	rs, err := ParseRanges([]string{"192.0.2.10-16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tm := Timing{Name: "test", Concurrency: 4, Timeout: 150 * time.Millisecond, Retries: 1, Rate: 0}
	res, err := Sweep(context.Background(), Options{
		Addrs: Addrs(rs, nil), Ports: []int{22, 80, 443, 8291}, Timing: tm, Identify: true,
		SNMP: []string{"env:BAD", "env:GOOD"}, SNMPProbe: probe,
		MNDP: true, MNDPAddr: "127.0.0.1:0", MNDPRefresh: []netip.AddrPort{resp.LocalAddr().(*net.UDPAddr).AddrPort()}, MNDPWait: 300 * time.Millisecond,
		Gateway: netip.MustParseAddr("192.0.2.11"), Local: map[netip.Addr]bool{netip.MustParseAddr("192.0.2.14"): true},
		Dial: fn.dial, Neighbors: neighbors,
		LookupPTR: func(_ context.Context, a string) ([]string, error) {
			if a == "192.0.2.12" {
				return []string{"nas.lab.example."}, nil
			}
			return nil, errors.New("no PTR")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Host{}
	var addrs []string
	for _, h := range res.Hosts {
		got[h.Address] = h
		addrs = append(addrs, h.Address)
	}
	if want := []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "198.51.100.30"}; !slices.Equal(addrs, want) {
		t.Fatalf("hosts %v, want %v", addrs, want)
	}
	linux := got["192.0.2.10"]
	if linux.Platform != "linux" || linux.Kind != inventory.KindHost || linux.MAC != "02:00:00:00:00:10" || linux.SSHPort != 22 ||
		!slices.Equal(linux.Methods, []string{"arp", "tcp"}) || !slices.Equal(linux.OpenPorts, []int{22}) {
		t.Errorf("linux host = %+v", linux)
	}
	ros := got["192.0.2.11"]
	if ros.Platform != "routeros" || ros.Name != "sw-core" || ros.Model != "CRS326-24G-2S+" || ros.Version != "7.16" || ros.Role != topology.RoleRouter ||
		!ros.Gateway || !slices.Equal(ros.OpenPorts, []int{22, 8291}) || !strings.Contains(ros.Guess, "ROSSSH") || !slices.Contains(ros.Methods, "mndp") {
		t.Errorf("routeros host = %+v", ros)
	}
	nas := got["192.0.2.12"]
	if nas.Platform != "" || nas.HTTP != "lighttpd; NAS" || nas.Name != "nas" || nas.DNSName != "nas.lab.example" {
		t.Errorf("nas = %+v", nas)
	}
	sw := got["192.0.2.13"]
	if sw.Platform != "snmp" || sw.Kind != inventory.KindSwitch || sw.Name != "acme-sw" || sw.SNMP == nil || sw.SNMP.Credential != "env:GOOD" || sw.Vendor != "Acme" {
		t.Errorf("snmp switch = %+v %+v", sw, sw.SNMP)
	}
	if self := got["192.0.2.14"]; !self.Self || self.Guess != "this machine" {
		t.Errorf("self = %+v", self)
	}
	if far := got["198.51.100.30"]; far.InRange || far.Name != "far-ap" || !slices.Equal(far.Methods, []string{"mndp"}) {
		t.Errorf("MNDP-only device = %+v", far)
	}
	// SNMP goes only to hosts that are up, and stops at the first
	// community that answers.
	for _, a := range snmpAsked {
		if strings.HasPrefix(a, "192.0.2.15") || strings.HasPrefix(a, "192.0.2.16") {
			t.Errorf("SNMP sent to a silent address: %s", a)
		}
	}
	if !slices.Contains(snmpAsked, "192.0.2.13 env:GOOD") || slices.Contains(snmpAsked, "192.0.2.10 env:NONE") {
		t.Errorf("snmp asked %v", snmpAsked)
	}
	// Silent addresses get the liveness ports and one retry, nothing more.
	if arpReads != 2 {
		t.Errorf("ARP read %d times, want 2 (after the probes and after the retry)", arpReads)
	}
	if res.Probes == 0 || res.Addresses != 7 {
		t.Errorf("probes %d, addresses %d", res.Probes, res.Addresses)
	}

	// The candidates leave out this machine and what is already mapped.
	cands := Candidates(res.Hosts, []*topology.Observations{{Source: "nas", Device: topology.DeviceInfo{Name: "nas"}}})
	var names []string
	for _, c := range cands {
		names = append(names, c.Name+"/"+c.Platform)
	}
	if want := []string{"192.0.2.10/linux", "sw-core/routeros", "acme-sw/snmp", "far-ap/routeros"}; !slices.Equal(names, want) {
		t.Errorf("candidates %v, want %v", names, want)
	}
}

func TestSweepPortsAndSilence(t *testing.T) {
	ssh := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n")) })
	fn := &fakeNet{routes: map[string]int{"192.0.2.20:2222": ssh}, up: map[string]bool{"192.0.2.20": true}, refused: closedPort(t)}
	res, err := Sweep(context.Background(), Options{
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.21")}, Ports: []int{2222},
		Timing: Timing{Name: "t", Concurrency: 2, Timeout: 100 * time.Millisecond, Rate: 1000},
		Dial:   fn.dial, Neighbors: func(context.Context) ([]NeighborEntry, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].SSHPort != 2222 || res.Hosts[0].Platform != "linux" {
		t.Fatalf("hosts = %+v", res.Hosts)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "ARP table read back empty") {
		t.Errorf("warnings = %v", res.Warnings)
	}
	c := Candidates(res.Hosts, nil)
	if len(c) != 1 || c[0].Port != 2222 {
		t.Errorf("candidate = %+v", c)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(100)
	start := time.Now()
	for range 11 {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Errorf("11 events at 100/s took %v", d)
	}
	if l.Count() != 11 {
		t.Errorf("count %d", l.Count())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := NewLimiter(1)
	_ = slow.Wait(context.Background())
	if err := slow.Wait(ctx); err == nil {
		t.Error("Wait on a cancelled context")
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    Host
		want string // platform/kind/role
	}{
		{"rosssh", Host{SSHBanner: "SSH-2.0-ROSSSH"}, "routeros/switch/switch"},
		{"winbox", Host{OpenPorts: []int{80, 8291}}, "routeros/switch/switch"},
		{"routeros snmp", Host{SNMP: &SNMPInfo{Descr: "RouterOS CRS328-24P-4S+", ObjectID: "1.3.6.1.4.1.14988.1"}}, "routeros/switch/switch"},
		{"gateway", Host{SSHBanner: "SSH-2.0-ROSSSH", Gateway: true}, "routeros/switch/router"},
		{"net-snmp linux", Host{SNMP: &SNMPInfo{Descr: "Linux navdev 6.12.0 #1 SMP x86_64", ObjectID: "1.3.6.1.4.1.8072.3.2.10"}}, "linux/host/host"},
		{"router snmp", Host{SNMP: &SNMPInfo{Descr: "Juniper SRX", ObjectID: "1.3.6.1.4.1.2636.1", Services: 4}}, "snmp/switch/router"},
		{"printer snmp", Host{SNMP: &SNMPInfo{Descr: "HP LaserJet", Services: 72}}, "//unknown"},
		{"openssh", Host{SSHBanner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"}, "linux/host/host"},
		{"freebsd", Host{SSHBanner: "SSH-2.0-OpenSSH_9.7 FreeBSD-20240318"}, "//unknown"},
		{"windows", Host{OpenPorts: []int{445, 3389}, SSHBanner: "SSH-2.0-OpenSSH_for_Windows_9.5"}, "//unknown"},
		{"cisco", Host{SSHBanner: "SSH-2.0-Cisco-1.25"}, "//unknown"},
		{"web", Host{OpenPorts: []int{80}, HTTP: "HTTP 401"}, "//unknown"},
	} {
		h := tc.h
		Classify(&h)
		if got := h.Platform + "/" + string(h.Kind) + "/" + string(h.Role); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, got, h.Guess, tc.want)
		}
		if h.Guess == "" {
			t.Errorf("%s: no guess", tc.name)
		}
	}
	h := Host{OpenPorts: []int{445, 3389}}
	Classify(&h)
	if h.OS != "Windows" {
		t.Errorf("windows OS = %q", h.OS)
	}
}

func TestPlannerSweepLogins(t *testing.T) {
	inv := &inventory.Inventory{Discovery: inventory.Discovery{Credentials: map[string][]inventory.Login{
		"routeros": {{Credentials: "keyring:ros"}},
		"snmp":     {{Credentials: "keyring:a"}, {Credentials: "keyring:b"}},
	}}}
	p := &Planner{Inventory: inv, Scope: Scope{netip.MustParsePrefix("192.0.2.0/24")}, Mapped: map[string]bool{}, Date: "2026-11-28"}
	plan := p.Plan([]Candidate{
		{Name: "sw-core", Addresses: []string{"192.0.2.11"}, Platform: "routeros", Kind: inventory.KindSwitch, SNMP: "keyring:b", SeenBy: []string{"sweep"}},
		{Name: "acme-sw", Addresses: []string{"192.0.2.13"}, Platform: "snmp", Kind: inventory.KindSwitch, SNMP: "keyring:b", SeenBy: []string{"sweep"}},
		{Name: "dev", Addresses: []string{"192.0.2.20"}, Platform: "linux", Kind: inventory.KindHost, Port: 2222, SeenBy: []string{"sweep"}},
	})
	if len(plan.Next) != 2 || len(plan.Proposals) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	if l := plan.Next[0].Logins; len(l) != 2 || l[0].Credentials != "keyring:ros" || l[1].Transport != "snmp" || l[1].Credentials != "keyring:b" {
		t.Errorf("routeros logins = %+v", l)
	}
	if l := plan.Next[1].Logins; len(l) != 1 || l[0].Credentials != "keyring:b" || l[0].Transport != "snmp" {
		t.Errorf("snmp logins = %+v", l)
	}
	if pr := plan.Proposals[0]; pr.Target.Port != 2222 || pr.Target.Labels["discovered.by"] != "sweep" {
		t.Errorf("linux proposal = %+v", pr.Target)
	}
}

func TestMergeCandidates(t *testing.T) {
	lldp := []Candidate{{Name: "sw-core", Addresses: []string{"192.0.2.11"}, Platform: "routeros", Kind: inventory.KindSwitch, SeenBy: []string{"web-1 eth0"}, Methods: []string{"lldp"}}}
	swept := []Candidate{
		{Name: "192.0.2.11", Addresses: []string{"192.0.2.11"}, MAC: "02:00:00:00:00:11", SNMP: "keyring:b", SeenBy: []string{"sweep"}, Methods: []string{"tcp"}},
		{Name: "nas", Addresses: []string{"192.0.2.12"}, SeenBy: []string{"sweep"}},
	}
	got := MergeCandidates(lldp, swept)
	if len(got) != 2 || got[0].Name != "sw-core" || got[0].MAC != "02:00:00:00:00:11" || got[0].SNMP != "keyring:b" ||
		!slices.Equal(got[0].SeenBy, []string{"web-1 eth0", "sweep"}) || !slices.Equal(got[0].Methods, []string{"lldp", "tcp"}) {
		t.Errorf("merged = %+v", got)
	}
}
