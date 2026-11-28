package topology

import "strings"

// Routing is a device's routing state: tables and VRFs, BGP peers and
// OSPF. It is vendor-neutral, so RouterOS, Linux (FRR, BIRD) and SNMP
// (BGP4-MIB, OSPF-MIB) sources fill the same fields. Unknown values stay
// empty or nil.
type Routing struct {
	Tables []RoutingTable `json:"tables,omitempty" yaml:"tables,omitempty"`
	BGP    []BGPPeer      `json:"bgp,omitempty" yaml:"bgp,omitempty"`
	OSPF   *OSPF          `json:"ospf,omitempty" yaml:"ospf,omitempty"`
	// Daemon names what supplied BGP and OSPF: routeros, frr, bird.
	Daemon string `json:"daemon,omitempty" yaml:"daemon,omitempty"`
}

// RoutingTable is one routing table, with its VRF when it belongs to one.
type RoutingTable struct {
	Name       string   `json:"name" yaml:"name"`
	VRF        string   `json:"vrf,omitempty" yaml:"vrf,omitempty"`
	Interfaces []string `json:"interfaces,omitempty" yaml:"interfaces,omitempty"` // VRF members
	Routes     int      `json:"routes" yaml:"routes"`
	ECMPRoutes int      `json:"ecmp_routes,omitempty" yaml:"ecmp_routes,omitempty"`
}

// BGPPeer is one BGP neighbour and its session.
type BGPPeer struct {
	Name          string `json:"name,omitempty" yaml:"name,omitempty"`
	Description   string `json:"description,omitempty" yaml:"description,omitempty"`
	Instance      string `json:"instance,omitempty" yaml:"instance,omitempty"`
	VRF           string `json:"vrf,omitempty" yaml:"vrf,omitempty"`
	AddressFamily string `json:"address_family,omitempty" yaml:"address_family,omitempty"`
	LocalAS       int64  `json:"local_as,omitempty" yaml:"local_as,omitempty"`
	RemoteAS      int64  `json:"remote_as,omitempty" yaml:"remote_as,omitempty"`
	LocalAddress  string `json:"local_address,omitempty" yaml:"local_address,omitempty"`
	RemoteAddress string `json:"remote_address" yaml:"remote_address"`
	RemoteID      string `json:"remote_id,omitempty" yaml:"remote_id,omitempty"`
	// State is the BGP FSM state (idle, connect, active, opensent,
	// openconfirm, established) in lower case.
	State         string `json:"state" yaml:"state"`
	Established   bool   `json:"established" yaml:"established"`
	Disabled      bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty" yaml:"uptime_seconds,omitempty"`
	// Prefix counts are nil when the source does not report them.
	PrefixesReceived *int64 `json:"prefixes_received,omitempty" yaml:"prefixes_received,omitempty"`
	PrefixesSent     *int64 `json:"prefixes_sent,omitempty" yaml:"prefixes_sent,omitempty"`
}

// OSPF is the OSPF state of one device (v2 and v3).
type OSPF struct {
	Instances  []OSPFInstance  `json:"instances,omitempty" yaml:"instances,omitempty"`
	Interfaces []OSPFInterface `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	Neighbors  []OSPFNeighbor  `json:"neighbors,omitempty" yaml:"neighbors,omitempty"`
}

// OSPFInstance is one OSPF process.
type OSPFInstance struct {
	Name     string     `json:"name,omitempty" yaml:"name,omitempty"`
	Version  int        `json:"version,omitempty" yaml:"version,omitempty"`
	RouterID string     `json:"router_id,omitempty" yaml:"router_id,omitempty"`
	VRF      string     `json:"vrf,omitempty" yaml:"vrf,omitempty"`
	Areas    []OSPFArea `json:"areas,omitempty" yaml:"areas,omitempty"`
	Disabled bool       `json:"disabled,omitempty" yaml:"disabled,omitempty"`
}

// OSPFArea is one area of an instance.
type OSPFArea struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	Type string `json:"type,omitempty" yaml:"type,omitempty"` // default, stub, nssa
	LSAs *int   `json:"lsas,omitempty" yaml:"lsas,omitempty"`
}

// OSPFInterface is an interface OSPF runs on.
type OSPFInterface struct {
	Instance    string `json:"instance,omitempty" yaml:"instance,omitempty"`
	Area        string `json:"area,omitempty" yaml:"area,omitempty"`
	Interface   string `json:"interface" yaml:"interface"`
	Address     string `json:"address,omitempty" yaml:"address,omitempty"`
	NetworkType string `json:"network_type,omitempty" yaml:"network_type,omitempty"`
	// State is the interface state: dr, bdr, drother, ptp, loopback, down,
	// waiting, passive.
	State    string `json:"state,omitempty" yaml:"state,omitempty"`
	Cost     int    `json:"cost,omitempty" yaml:"cost,omitempty"`
	Priority int    `json:"priority,omitempty" yaml:"priority,omitempty"`
	Passive  bool   `json:"passive,omitempty" yaml:"passive,omitempty"`
	DR       string `json:"dr,omitempty" yaml:"dr,omitempty"`
	BDR      string `json:"bdr,omitempty" yaml:"bdr,omitempty"`
}

// OSPFNeighbor is one adjacency.
type OSPFNeighbor struct {
	Instance  string `json:"instance,omitempty" yaml:"instance,omitempty"`
	Area      string `json:"area,omitempty" yaml:"area,omitempty"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
	Address   string `json:"address" yaml:"address"`
	RouterID  string `json:"router_id,omitempty" yaml:"router_id,omitempty"`
	// State is the neighbour FSM state in lower case: down, attempt, init,
	// 2-way, exstart, exchange, loading, full.
	State         string `json:"state" yaml:"state"`
	Role          string `json:"role,omitempty" yaml:"role,omitempty"` // the neighbour's role: dr, bdr, drother
	Priority      int    `json:"priority,omitempty" yaml:"priority,omitempty"`
	StateChanges  int    `json:"state_changes,omitempty" yaml:"state_changes,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty" yaml:"uptime_seconds,omitempty"`
}

// NormalizeOSPFState lower-cases a neighbour or interface state and drops
// role suffixes and separators: "Full/DR" is "full", "2-Way/DROther" is
// "2-way", "TwoWay" is "2-way", "DR Other" is "drother".
func NormalizeOSPFState(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	s = strings.NewReplacer(" ", "", "_", "", "-", "").Replace(s)
	switch s {
	case "2way", "twoway":
		return "2-way"
	case "exstart":
		return "exstart"
	case "pointtopoint", "p2p":
		return "ptp"
	case "backup":
		return "bdr"
	case "other":
		return "drother"
	}
	return s
}

// NormalizeBGPState lower-cases a BGP state.
func NormalizeBGPState(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer(" ", "", "_", "", "-", "").Replace(s)
}

// LAG is a link aggregation (bond) with its members.
type LAG struct {
	Name string `json:"name" yaml:"name"`
	// Mode is normalised: 802.3ad, active-backup, balance-rr, balance-xor,
	// broadcast, balance-tlb, balance-alb.
	Mode        string      `json:"mode,omitempty" yaml:"mode,omitempty"`
	LACPRate    string      `json:"lacp_rate,omitempty" yaml:"lacp_rate,omitempty"` // slow, fast
	HashPolicy  string      `json:"hash_policy,omitempty" yaml:"hash_policy,omitempty"`
	MinLinks    int         `json:"min_links,omitempty" yaml:"min_links,omitempty"`
	ActorSystem string      `json:"actor_system,omitempty" yaml:"actor_system,omitempty"`
	Members     []LAGMember `json:"members" yaml:"members"`
}

// LACP reports whether the LAG negotiates with LACP.
func (l LAG) LACP() bool { return l.Mode == "802.3ad" }

// LAGMember is one port of a LAG.
type LAGMember struct {
	Interface string `json:"interface" yaml:"interface"`
	LinkUp    bool   `json:"link_up" yaml:"link_up"`
	// Aggregated says the port is in the active aggregator (LACP) or
	// carrying traffic; nil when the source cannot tell.
	Aggregated    *bool  `json:"aggregated,omitempty" yaml:"aggregated,omitempty"`
	PartnerSystem string `json:"partner_system,omitempty" yaml:"partner_system,omitempty"`
	PartnerKey    int    `json:"partner_key,omitempty" yaml:"partner_key,omitempty"`
	ActorKey      int    `json:"actor_key,omitempty" yaml:"actor_key,omitempty"`
	LinkFailures  int    `json:"link_failures,omitempty" yaml:"link_failures,omitempty"`
}

// NoPartner reports whether a LACP partner system ID is empty or all
// zeros, which means no LACP partner answered.
func NoPartner(sys string) bool {
	m := NormalizeMAC(sys)
	if i := strings.LastIndexByte(sys, ','); m == "" && i >= 0 {
		m = NormalizeMAC(sys[i+1:]) // "65535,00:00:00:00:00:00"
	}
	return m == "" || m == "00:00:00:00:00:00"
}
