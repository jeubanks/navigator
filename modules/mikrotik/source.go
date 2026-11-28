package mikrotik

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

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

	// Counters the CLI prints separately; REST /interface already has them.
	pIfStats  = "/interface/stats"
	pEthStats = "/interface/ethernet/stats"
)

var requiredPaths = []string{pIdentity, pResource}

var optionalPaths = []string{
	pRouterboard, pHealth, pInterface, pEthernet, pBonding, pBridge, pBridgePort,
	pBridgeVLAN, pBridgeHost, pVLAN, pIfList, pIfListMem, pAddress, pRoute, pARP,
	pNeighbor, pDiscovery, pIfStats, pEthStats,
}

// errSkip means the source has no separate call for a menu, because
// another menu already carries its data.
var errSkip = errors.New("not needed for this source")

// snapshot is everything read from one device.
type snapshot struct {
	via         string
	data        map[string][]record
	unavailable map[string]string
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
func read(ctx context.Context, src source) (*snapshot, error) {
	s := &snapshot{via: src.name(), data: map[string][]record{}, unavailable: map[string]string{}}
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
		rs, err := src.get(ctx, p)
		if errors.Is(err, errSkip) {
			continue
		}
		if err != nil {
			s.unavailable[p] = err.Error()
			continue
		}
		s.data[p] = rs
	}
	return s, nil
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
