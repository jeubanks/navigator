// Package topology holds Navigator's network map model. This first part is
// the per-target raw material that module Mappers return (Observations) and
// the link rules that give every edge a confidence label. Device identity
// merge, snapshots and renderers build on it (see docs/network-discovery.md).
package topology

import (
	"strings"
	"time"
)

// Observations is what one managed target knows about the network around
// it: its own identity, its interfaces, and the tables it holds about
// others. Fields a source cannot know are left empty, never guessed.
type Observations struct {
	Source     string      `json:"source" yaml:"source"` // target name, or "sweep"
	Seen       time.Time   `json:"seen" yaml:"seen"`
	Device     DeviceInfo  `json:"device" yaml:"device"`
	Interfaces []Interface `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	Addresses  []Address   `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	Neighbors  []Neighbor  `json:"neighbors,omitempty" yaml:"neighbors,omitempty"`
	FDB        []FDBEntry  `json:"fdb,omitempty" yaml:"fdb,omitempty"`
	ARP        []ARPEntry  `json:"arp,omitempty" yaml:"arp,omitempty"`
	VLANs      []VLAN      `json:"vlans,omitempty" yaml:"vlans,omitempty"`
	Routes     []Route     `json:"routes,omitempty" yaml:"routes,omitempty"`
	LAGs       []LAG       `json:"lags,omitempty" yaml:"lags,omitempty"`
	Routing    *Routing    `json:"routing,omitempty" yaml:"routing,omitempty"`
	// Notes say why a table is missing when the fix is the user's, for
	// example a command that needs sudo. nav map shows them as warnings.
	Notes []string `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// DeviceInfo identifies the observing device.
type DeviceInfo struct {
	Name       string   `json:"name" yaml:"name"`
	Role       Role     `json:"role,omitempty" yaml:"role,omitempty"`
	Vendor     string   `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Model      string   `json:"model,omitempty" yaml:"model,omitempty"`
	Serial     string   `json:"serial,omitempty" yaml:"serial,omitempty"`
	OS         string   `json:"os,omitempty" yaml:"os,omitempty"`
	Version    string   `json:"version,omitempty" yaml:"version,omitempty"`
	ChassisMAC string   `json:"chassis_mac,omitempty" yaml:"chassis_mac,omitempty"`
	MACs       []string `json:"macs,omitempty" yaml:"macs,omitempty"` // every local MAC (interfaces, bridge)
}

// Role is what a device does on the network.
type Role string

// Device roles.
const (
	RoleRouter  Role = "router"
	RoleSwitch  Role = "switch"
	RoleAP      Role = "ap"
	RoleHost    Role = "host"
	RoleK8sNode Role = "k8s-node"
	// RoleContainer is a container behind its host's bridge (reported by
	// the container module, never managed by itself).
	RoleContainer Role = "container"
	RoleUnknown   Role = "unknown"
)

// Interface is one interface of the observing device.
type Interface struct {
	Name     string `json:"name" yaml:"name"`
	Type     string `json:"type,omitempty" yaml:"type,omitempty"`
	MAC      string `json:"mac,omitempty" yaml:"mac,omitempty"`
	MTU      int    `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	L2MTU    int    `json:"l2mtu,omitempty" yaml:"l2mtu,omitempty"`
	Speed    int64  `json:"speed,omitempty" yaml:"speed,omitempty"` // bits per second
	Duplex   string `json:"duplex,omitempty" yaml:"duplex,omitempty"`
	Running  bool   `json:"running" yaml:"running"`
	Disabled bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	// Bridge is the bridge this port belongs to, and PVID its untagged VLAN.
	Bridge string `json:"bridge,omitempty" yaml:"bridge,omitempty"`
	PVID   int    `json:"pvid,omitempty" yaml:"pvid,omitempty"`
	// FrameTypes is what a bridge port admits: "tagged" (VLAN-tagged
	// only, so its PVID carries nothing), "untagged", or "all". Empty when
	// unknown.
	FrameTypes string `json:"frame_types,omitempty" yaml:"frame_types,omitempty"`
	// STPState is the port's spanning tree state: "forwarding",
	// "blocking" (discarding, listening or learning, or an alternate or
	// backup role), "disabled", or "off" when the bridge runs no spanning
	// tree. Empty when unknown. STPRole is the vendor's role name.
	STPState string `json:"stp_state,omitempty" yaml:"stp_state,omitempty"`
	STPRole  string `json:"stp_role,omitempty" yaml:"stp_role,omitempty"`
	// Members lists LAG (bond) member ports; Parent is a VLAN's parent.
	Members []string `json:"members,omitempty" yaml:"members,omitempty"`
	Parent  string   `json:"parent,omitempty" yaml:"parent,omitempty"`
	VLANID  int      `json:"vlan_id,omitempty" yaml:"vlan_id,omitempty"`
	Comment string   `json:"comment,omitempty" yaml:"comment,omitempty"`
}

// Address is an IP address on an interface.
type Address struct {
	Address   string `json:"address" yaml:"address"` // CIDR, e.g. 10.0.10.2/24
	Network   string `json:"network,omitempty" yaml:"network,omitempty"`
	Interface string `json:"interface" yaml:"interface"`
	Dynamic   bool   `json:"dynamic,omitempty" yaml:"dynamic,omitempty"`
}

// Neighbor is one entry of a discovery protocol table (LLDP, CDP, MNDP).
// One neighbour heard by several protocols is one entry with several
// Methods.
type Neighbor struct {
	LocalInterface  string   `json:"local_interface" yaml:"local_interface"`
	Identity        string   `json:"identity,omitempty" yaml:"identity,omitempty"`
	RemoteInterface string   `json:"remote_interface,omitempty" yaml:"remote_interface,omitempty"`
	Address         string   `json:"address,omitempty" yaml:"address,omitempty"`
	Address6        string   `json:"address6,omitempty" yaml:"address6,omitempty"`
	MAC             string   `json:"mac,omitempty" yaml:"mac,omitempty"`
	Platform        string   `json:"platform,omitempty" yaml:"platform,omitempty"`
	Version         string   `json:"version,omitempty" yaml:"version,omitempty"`
	Board           string   `json:"board,omitempty" yaml:"board,omitempty"`
	SystemDesc      string   `json:"system_description,omitempty" yaml:"system_description,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Methods         []string `json:"methods" yaml:"methods"` // lldp, cdp, mndp
}

// FDBEntry is one learned or static bridge forwarding entry.
type FDBEntry struct {
	MAC       string `json:"mac" yaml:"mac"`
	VLAN      int    `json:"vlan,omitempty" yaml:"vlan,omitempty"`
	Interface string `json:"interface" yaml:"interface"` // the bridge port
	Bridge    string `json:"bridge,omitempty" yaml:"bridge,omitempty"`
	Local     bool   `json:"local,omitempty" yaml:"local,omitempty"` // one of the device's own MACs
	Dynamic   bool   `json:"dynamic,omitempty" yaml:"dynamic,omitempty"`
}

// ARPEntry maps an IP address to a MAC.
type ARPEntry struct {
	IP        string `json:"ip" yaml:"ip"`
	MAC       string `json:"mac,omitempty" yaml:"mac,omitempty"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
	Dynamic   bool   `json:"dynamic,omitempty" yaml:"dynamic,omitempty"`
	Complete  bool   `json:"complete" yaml:"complete"`
}

// VLAN is one VLAN's port membership on a bridge.
type VLAN struct {
	ID       int      `json:"id" yaml:"id"`
	Name     string   `json:"name,omitempty" yaml:"name,omitempty"`
	Bridge   string   `json:"bridge,omitempty" yaml:"bridge,omitempty"`
	Tagged   []string `json:"tagged,omitempty" yaml:"tagged,omitempty"`
	Untagged []string `json:"untagged,omitempty" yaml:"untagged,omitempty"`
}

// Route is one routing table entry.
type Route struct {
	Destination string `json:"destination" yaml:"destination"`
	Gateway     string `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	Interface   string `json:"interface,omitempty" yaml:"interface,omitempty"`
	// Gateways lists every next hop of an ECMP route.
	Gateways  []string `json:"gateways,omitempty" yaml:"gateways,omitempty"`
	Distance  int      `json:"distance,omitempty" yaml:"distance,omitempty"`
	Active    bool     `json:"active" yaml:"active"`
	ECMP      bool     `json:"ecmp,omitempty" yaml:"ecmp,omitempty"`
	Connected bool     `json:"connected,omitempty" yaml:"connected,omitempty"`
	// Protocol is where the route came from: connect, static, bgp, ospf,
	// rip, dhcp, kernel...
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Table    string `json:"table,omitempty" yaml:"table,omitempty"`
	VRF      string `json:"vrf,omitempty" yaml:"vrf,omitempty"`
}

// Default reports whether r is a default route.
func (r Route) Default() bool { return r.Destination == "0.0.0.0/0" || r.Destination == "::/0" }

// NormalizeMAC returns mac in lower case with colons, or "" when it is not
// a 48-bit MAC. Dashes, dots (Cisco style) and missing separators are
// accepted.
func NormalizeMAC(mac string) string {
	var hex []byte
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
			hex = append(hex, c)
		case c >= 'A' && c <= 'F':
			hex = append(hex, c+'a'-'A')
		case c == ':' || c == '-' || c == '.':
		default:
			return ""
		}
	}
	if len(hex) != 12 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.Write(hex[i : i+2])
	}
	return b.String()
}
