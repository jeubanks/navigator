package mikrotik

import (
	"slices"
	"testing"

	"github.com/jeubanks/navigator/pkg/topology"
)

func TestParseUptime(t *testing.T) {
	for in, want := range map[string]int64{
		"1w2d3h4m5s":          604800 + 2*86400 + 3*3600 + 4*60 + 5,
		"10w5d11:45:59":       75*86400 + 11*3600 + 45*60 + 59,
		"03:04:05":            3*3600 + 4*60 + 5,
		"5m30s120ms":          330,
		"1970-03-17 11:45:19": 75*86400 + 11*3600 + 45*60 + 19,
		"":                    0,
	} {
		if got := parseUptime(in); got != want {
			t.Errorf("parseUptime(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestHelpers(t *testing.T) {
	if got := expandVLANs("10,20,100-102,0,5000"); !slices.Equal(got, []int{10, 20, 100, 101, 102}) {
		t.Errorf("expandVLANs = %v", got)
	}
	if got := parseBytes("1024.0MiB"); got != 1<<30 {
		t.Errorf("parseBytes = %d", got)
	}
	if v, ch := splitVersion("6.49.10 (long-term)"); v != "6.49.10" || ch != "long-term" {
		t.Errorf("splitVersion = %q %q", v, ch)
	}
	if remotePort("BR1/ether1", "MikroTik") != "ether1" || remotePort("Gi1/0/1", "Cisco") != "Gi1/0/1" {
		t.Error("remotePort")
	}
	names := []string{"ether10", "sfp1", "ether2", "ether1"}
	slices.SortFunc(names, compareIfName)
	if !slices.Equal(names, []string{"ether1", "ether2", "ether10", "sfp1"}) {
		t.Errorf("sorted = %v", names)
	}
}

// v6 output below is written from the RouterOS v6 print formats for the
// fallback path; no v6 device was available to record from.
func TestParseTerseV6(t *testing.T) {
	out := `Flags: X - disabled, I - invalid, D - dynamic, L - local, E - external
 0   D   mac-address=02:00:5E:10:00:01 vid=1 on-interface=ether2 bridge=bridge age=1s
 1  DL   mac-address=02:00:5E:10:00:02 on-interface=bridge bridge=bridge
 2 X     mac-address=02:00:5E:10:00:03 on-interface=ether3 bridge=bridge comment="old \"printer\""
`
	rs := parseTerse(out, flagsFor(pBridgeHost))
	if len(rs) != 3 {
		t.Fatalf("records = %v", rs)
	}
	if !rs[0].bool("dynamic") || rs[0].bool("local") || rs[0]["on-interface"] != "ether2" || rs[0].int("vid") != 1 {
		t.Errorf("rs[0] = %v", rs[0])
	}
	if !rs[1].bool("local") || !rs[2].bool("disabled") || rs[2]["comment"] != `old "printer"` {
		t.Errorf("rs[1] = %v, rs[2] = %v", rs[1], rs[2])
	}

	res := parseKeyValueLines(`                   uptime: 2w3d04:05:06
                  version: 6.49.10 (long-term)
              free-memory: 40.5MiB
             total-memory: 64.0MiB
                board-name: hEX
`)
	s := &snapshot{data: map[string][]record{
		pIdentity:   {{"name": "hex-1"}},
		pResource:   {res},
		pBridgeHost: rs,
		pHealth:     {parseKeyValueLines("     voltage: 24.1V\n temperature: 41C\n")},
	}}
	d := parse(s)
	if d.Version != "6.49.10" || d.Channel != "long-term" || d.UptimeSeconds != 17*86400+4*3600+5*60+6 || d.Memory.TotalBytes != 64<<20 || d.Board != "hEX" {
		t.Errorf("device = %+v", d)
	}
	if len(d.FDB) != 2 || d.FDB[0].MAC != "02:00:5e:10:00:02" || !d.FDB[0].Local {
		t.Errorf("fdb = %+v", d.FDB)
	}
	if len(d.Health) != 2 || d.Health[0] != (healthFact{Name: "temperature", Value: "41", Unit: "C"}) {
		t.Errorf("health = %+v", d.Health)
	}
}

func TestChecksFromThresholds(t *testing.T) {
	d := &device{
		Identity: "sw",
		CPU:      cpuFact{LoadPct: 97},
		Memory:   capacity{TotalBytes: 100, FreeBytes: 8},
		Health:   []healthFact{{Name: "cpu-temperature", Value: "74", Unit: "C"}, {Name: "psu2-state", Value: "fail"}},
		Firmware: &firmware{Current: "7.15", Upgrade: "7.16"},
		Interfaces: []ifaceFact{
			{Name: "ether1", RxPackets: 1000, RxErrors: 5},
			{Name: "ether2", RxPackets: 1000, RxErrors: 0},
		},
		InterfaceLists: map[string][]string{"WAN": {"ether1"}},
		Discovery:      &discoveryFact{InterfaceList: "all"},
		Neighbors:      []topology.Neighbor{{LocalInterface: "ether5", Identity: "sw", MAC: "02:00:5e:00:00:09"}},
		macs:           []string{"02:00:5e:00:00:09"},
	}
	for _, tc := range []struct {
		got  string
		want string
	}{
		{string(checkCPU(d, 80, 95).Status), "fail"},
		{string(checkFree("m", "memory", d.Memory, 10, 5).Status), "warn"},
		{string(checkFree("s", "storage", d.Storage, 10, 5).Status), "skip"},
		{string(checkHealth(d, 70, 85).Status), "fail"},
		{string(checkFirmware(d).Status), "warn"},
		{string(checkInterfaceErrors(d, 0.1).Status), "warn"},
		{string(checkDiscoveryOnWAN(d).Status), "warn"},
		{string(checkLoop(d).Status), "fail"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %s, want %s", tc.got, tc.want)
		}
	}
	d.Discovery.InterfaceList = "LAN"
	d.InterfaceLists["LAN"] = []string{"ether2"}
	if s := checkDiscoveryOnWAN(d).Status; s != "pass" {
		t.Errorf("discovery on LAN list = %s", s)
	}
}

func TestCLIErrors(t *testing.T) {
	if cliError("bad command name serialize (line 1 column 7)\n") == nil {
		t.Error("bad command not detected")
	}
	if cliError(`[{"name":"ether1"}]`) != nil {
		t.Error("JSON taken as an error")
	}
	if menu("/interface/bridge/host") != "/interface bridge host" {
		t.Error(menu("/interface/bridge/host"))
	}
	if jsonCommand(pResource) != ":put [:serialize to=json [/system resource get]]" {
		t.Error(jsonCommand(pResource))
	}
	if terseCommand(pARP) != "/ip arp print terse without-paging" {
		t.Error(terseCommand(pARP))
	}
}

func TestSTPStateAndRate(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		p        portFact
		protocol string
		want     string
	}{
		{portFact{Role: "designated-port"}, "none", "off"},
		{portFact{Role: "alternate-port", Forwarding: &no}, "rstp", "blocking"},
		{portFact{Role: "backup-port"}, "rstp", "blocking"},
		{portFact{Role: "root-port", Forwarding: &yes}, "rstp", "forwarding"},
		{portFact{Role: "designated-port", Forwarding: &no}, "rstp", "blocking"}, // still learning
		{portFact{Role: "designated-port"}, "mstp", "forwarding"},
		{portFact{Role: "disabled-port"}, "rstp", "disabled"},
		{portFact{Disabled: true}, "rstp", "disabled"},
		{portFact{}, "rstp", ""},
		{portFact{}, "", ""},
	} {
		if got := stpState(tc.p, tc.protocol); got != tc.want {
			t.Errorf("stpState(%+v, %q) = %q, want %q", tc.p, tc.protocol, got, tc.want)
		}
	}
	for in, want := range map[string]int64{"10Mbps": 10_000_000, "1Gbps": 1_000_000_000, "2.5Gbps": 2_500_000_000, "10Gbps": 10_000_000_000, "": 0, "unknown": 0} {
		if got := parseRate(in); got != want {
			t.Errorf("parseRate(%q) = %d, want %d", in, got, want)
		}
	}
}
