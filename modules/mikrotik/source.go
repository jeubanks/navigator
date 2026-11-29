package mikrotik

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// navNow is nav's clock; tests replace it.
var navNow = time.Now

// record is one RouterOS item: property names to values, as the REST API
// returns them (every value a string, booleans as "true"/"false").
type record map[string]string

func (r record) bool(k string) bool { return r[k] == "true" || r[k] == "yes" }

func (r record) int(k string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(r[k]))
	return n
}

func (r record) int64(k string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(r[k]), 10, 64)
	return n
}

// list splits a comma-separated value, dropping empties.
func (r record) list(k string) []string {
	var out []string
	for _, s := range strings.Split(r[k], ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// errNotFound means the menu does not exist on this device (an optional
// package is missing, or the hardware lacks the feature).
var errNotFound = errors.New("not present on this device")

// source reads RouterOS menus. path is in REST form, e.g.
// "/interface/bridge/host". Menus that hold one item (such as
// /system/resource) return one record.
type source interface {
	get(ctx context.Context, path string) ([]record, error)
	// name is "rest" or "ssh", for facts.
	name() string
}

// Menus the module reads, in order. All are read-only prints or GETs.
const (
	pIdentity    = "/system/identity"
	pResource    = "/system/resource"
	pRouterboard = "/system/routerboard"
	pHealth      = "/system/health"
	pInterface   = "/interface"
	pEthernet    = "/interface/ethernet"
	pBonding     = "/interface/bonding"
	pBridge      = "/interface/bridge"
	pBridgePort  = "/interface/bridge/port"
	pBridgeVLAN  = "/interface/bridge/vlan"
	pBridgeHost  = "/interface/bridge/host"
	pVLAN        = "/interface/vlan"
	pIfList      = "/interface/list"
	pIfListMem   = "/interface/list/member"
	pAddress     = "/ip/address"
	pRoute       = "/ip/route"
	pARP         = "/ip/arp"
	pNeighbor    = "/ip/neighbor"
	pDiscovery   = "/ip/neighbor/discovery-settings"
	pClock       = "/system/clock"
	pNTPClient   = "/system/ntp/client"
	pNTPServers  = "/system/ntp/client/servers" // v7.x

	pRoutingTable = "/routing/table"
	pVRF          = "/ip/vrf"
	pRoute6       = "/ipv6/route"
	pBGPConn      = "/routing/bgp/connection" // v7
	pBGPSession   = "/routing/bgp/session"    // v7
	pBGPPeer      = "/routing/bgp/peer"       // v6
	pOSPFInst     = "/routing/ospf/instance"
	pOSPFArea     = "/routing/ospf/area"
	pOSPFIface    = "/routing/ospf/interface"
	pOSPFNbr      = "/routing/ospf/neighbor"
	pOSPFLSA      = "/routing/ospf/lsa"

	// Counters the CLI prints separately; REST /interface already has them.
	pIfStats  = "/interface/stats"
	pEthStats = "/interface/ethernet/stats"
)

var requiredPaths = []string{pIdentity, pResource}

// optionalPaths are read in order after the required ones. The routes
// come last (see read), once the BGP prefix counts say how big they are.
var optionalPaths = []string{
	pRouterboard, pHealth, pInterface, pEthernet, pBonding, pBridge, pBridgePort,
	pBridgeVLAN, pBridgeHost, pVLAN, pIfList, pIfListMem, pAddress, pARP,
	pNeighbor, pDiscovery, pIfStats, pEthStats, pClock, pNTPClient, pNTPServers,
	pRoutingTable, pVRF, pBGPConn, pBGPSession, pBGPPeer,
	pOSPFInst, pOSPFArea, pOSPFIface, pOSPFNbr, pOSPFLSA,
}

// routePaths are read last.
var routePaths = []string{pRoute, pRoute6}

// versionPaths exist on only one of v6 and v7 (or need the routing
// package), so their absence is not worth reporting.
var versionPaths = map[string]bool{
	pRoutingTable: true, pVRF: true, pBGPConn: true, pBGPSession: true, pBGPPeer: true,
	pOSPFInst: true, pOSPFArea: true, pOSPFIface: true, pOSPFNbr: true, pOSPFLSA: true,
	pRoute6: true, pNTPServers: true,
}

// noBGP is the query suffix that leaves BGP routes out of a route menu.
const noBGP = "?bgp=false"

// defaultMaxRoutes is how many BGP prefixes a device may hold before nav
// stops reading BGP routes (vars.max_routes), so a full-table router is
// not asked for a million routes.
const defaultMaxRoutes = 20000

// bondMonitor is implemented by sources that can read LACP member state.
type bondMonitor interface {
	monitorBond(ctx context.Context, bond string) ([]record, error)
}

// ethMonitor is implemented by sources that can read the negotiated
// rate and duplex of ethernet ports ("monitor once" is read-only; REST
// would need a POST, which nav never sends).
type ethMonitor interface {
	monitorEthernet(ctx context.Context, ports []string) ([]record, error)
}

// errSkip means the source has no separate call for a menu, because
// another menu already carries its data.
var errSkip = errors.New("not needed for this source")

// snapshot is everything read from one device.
type snapshot struct {
	via string
	// clockBefore and clockAfter are nav's clock around the read of
	// /system/clock, to compare the device clock with nav's.
	clockBefore, clockAfter time.Time

	data        map[string][]record
	unavailable map[string]string
	bondMembers map[string][]record // bond name to monitor-slaves output
	ethMonitor  map[string]record   // port name to "ethernet monitor once"
}

func (s *snapshot) one(path string) record {
	if rs := s.data[path]; len(rs) > 0 {
		return rs[0]
	}
	return record{}
}

// read fetches every menu one at a time, so polling a production switch
// stays light. The required menus must succeed; the rest are best effort
// and their failures are recorded under unavailable.
func read(ctx context.Context, src source, maxRoutes int) (*snapshot, error) {
	s := &snapshot{via: src.name(), data: map[string][]record{}, unavailable: map[string]string{}, bondMembers: map[string][]record{}, ethMonitor: map[string]record{}}
	for _, p := range requiredPaths {
		rs, err := src.get(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		s.data[p] = rs
	}
	for _, p := range optionalPaths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		before := navNow()
		rs, err := src.get(ctx, p)
		if p == pClock {
			s.clockBefore, s.clockAfter = before, navNow()
		}
		if errors.Is(err, errSkip) {
			continue
		}
		if err != nil {
			if worthReporting(p, err) {
				s.unavailable[p] = err.Error()
			}
			continue
		}
		s.data[p] = rs
	}
	if mon, ok := src.(bondMonitor); ok {
		for _, b := range s.data[pBonding] {
			name := b["name"]
			rs, err := mon.monitorBond(ctx, name)
			if err != nil {
				s.unavailable[pBonding+"/monitor-slaves "+name] = err.Error()
				continue
			}
			s.bondMembers[name] = rs
		}
	}
	if mon, ok := src.(ethMonitor); ok {
		var ports []string
		for _, r := range s.data[pInterface] {
			if r["type"] == "ether" && r.bool("running") {
				ports = append(ports, r["name"])
			}
		}
		if len(ports) > 0 {
			rs, err := mon.monitorEthernet(ctx, ports)
			if err != nil {
				s.unavailable[pEthernet+"/monitor"] = err.Error()
			}
			for _, r := range rs {
				s.ethMonitor[r["name"]] = r
			}
		}
	}
	prefixes := bgpPrefixTotal(s)
	for _, p := range routePaths {
		q := p
		if prefixes > int64(maxRoutes) {
			q = p + noBGP
			s.unavailable[p+" bgp"] = fmt.Sprintf("BGP routes left out: %d prefixes is over vars.max_routes %d", prefixes, maxRoutes)
		}
		rs, err := src.get(ctx, q)
		if err != nil {
			if worthReporting(p, err) {
				s.unavailable[p] = err.Error()
			}
			continue
		}
		s.data[p] = rs
	}
	recheckCPU(ctx, src, s)
	return s, nil
}

// cpuRecheckAt and cpuRecheckDelay: a cpu-load reading this high is read
// again after a pause. Small switches (a CRS328 has one 800 MHz core)
// spike on nav's own SSH login and table reads, and a check run straight
// after a collect saw 98% where the switch idled at 6%.
var (
	cpuRecheckAt    = 50
	cpuRecheckDelay = 2 * time.Second
)

// recheckCPU reads /system/resource again after a pause when the first
// cpu-load was high, and keeps the lower reading.
func recheckCPU(ctx context.Context, src source, s *snapshot) {
	res := s.data[pResource]
	if len(res) == 0 || res[0].int("cpu-load") < cpuRecheckAt {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(cpuRecheckDelay):
	}
	again, err := src.get(ctx, pResource)
	if err != nil || len(again) == 0 || again[0]["cpu-load"] == "" {
		return
	}
	if again[0].int("cpu-load") < res[0].int("cpu-load") {
		res[0]["cpu-load"] = again[0]["cpu-load"]
	}
}

// worthReporting is false for a menu that exists on only some releases and
// is missing here.
func worthReporting(path string, err error) bool {
	return !versionPaths[path] || !errors.Is(err, errNotFound)
}

// bgpPrefixTotal adds up the prefixes every BGP session has received.
func bgpPrefixTotal(s *snapshot) int64 {
	var n int64
	for _, p := range []string{pBGPSession, pBGPPeer} {
		for _, r := range s.data[p] {
			n += r.int64("prefix-count")
		}
	}
	return n
}

// decodeRecords turns a REST or :serialize JSON body (an array of objects,
// or one object) into records, writing every scalar as a string and arrays
// as comma-separated lists, like the REST API does.
func decodeRecords(b []byte) ([]record, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	switch x := v.(type) {
	case []any:
		out := make([]record, 0, len(x))
		for _, el := range x {
			m, ok := el.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("decode JSON: unexpected %T in list", el)
			}
			out = append(out, toRecord(m))
		}
		return out, nil
	case map[string]any:
		return []record{toRecord(x)}, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("decode JSON: unexpected %T", v)
	}
}

func toRecord(m map[string]any) record {
	r := make(record, len(m))
	for k, v := range m {
		r[k] = scalar(v)
	}
	return r
}

func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = scalar(e)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + "=" + scalar(x[k])
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(x)
	}
}
