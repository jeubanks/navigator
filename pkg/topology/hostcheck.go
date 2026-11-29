package topology

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Host checks: they join what a managed server reports about itself with
// what the switch it plugs into reports, and look across every ARP table
// for addresses that two devices answer for.
const (
	CheckHostVLAN    = "topology.host-vlan-mismatch"
	CheckHostMTU     = "topology.host-mtu-mismatch"
	CheckDuplicateIP = "topology.duplicate-ip"
)

// AddressConflict is an IP address that more than one device claims: it
// is configured on one managed device and answers ARP from another's MAC,
// or ARP tables disagree on its MAC.
type AddressConflict struct {
	Address string         `json:"address" yaml:"address"`
	Claims  []AddressClaim `json:"claims" yaml:"claims"`
}

// AddressClaim is one piece of evidence that a device holds an address.
type AddressClaim struct {
	Device    string `json:"device" yaml:"device"` // device ID
	MAC       string `json:"mac,omitempty" yaml:"mac,omitempty"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
	Source    string `json:"source" yaml:"source"` // target that reported it
	Method    string `json:"method" yaml:"method"` // interface or arp
}

var dockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// HostLocalInterface reports whether an interface name belongs to a
// container, VM NAT or overlay network whose addresses repeat from host
// to host (docker0 is 172.17.0.1 everywhere), so they never conflict.
func HostLocalInterface(name string) bool {
	if dockerBridge.MatchString(name) {
		return true
	}
	for _, p := range []string{"docker", "virbr", "cni", "podman", "flannel", "cali", "vxlan.calico", "tunl", "kube-", "lxcbr", "lxdbr", "cilium", "weave", "veth"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// virtualRouterMAC reports VRRP, HSRP and CARP-style shared MACs, which
// several routers use for one address on purpose.
func virtualRouterMAC(mac string) bool {
	return strings.HasPrefix(mac, "00:00:5e:00:01:") || strings.HasPrefix(mac, "00:00:5e:00:02:") ||
		strings.HasPrefix(mac, "00:00:0c:07:ac:") || strings.HasPrefix(mac, "00:00:0c:9f:f")
}

// addressConflicts finds addresses claimed by more than one device. A
// conflict needs ARP evidence: two devices that only have the same
// address configured (two hosts' docker0, two routers' 192.168.88.1 on
// separate networks) are not judged.
func addressConflicts(obs []*Observations, ids []string, b *builder) []AddressConflict {
	claims := map[string][]AddressClaim{}
	add := func(ip string, c AddressClaim) {
		if slices.Contains(claims[ip], c) {
			return
		}
		claims[ip] = append(claims[ip], c)
	}
	usable := func(s string) (string, bool) {
		a, err := netip.ParseAddr(s)
		if err != nil || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			return "", false
		}
		return a.String(), true
	}
	for i, o := range obs {
		macOf := map[string]string{}
		for _, in := range o.Interfaces {
			macOf[in.Name] = NormalizeMAC(in.MAC)
		}
		for _, a := range o.Addresses {
			p, err := netip.ParsePrefix(a.Address)
			if err != nil || HostLocalInterface(a.Interface) {
				continue
			}
			if ip, ok := usable(p.Addr().String()); ok {
				add(ip, AddressClaim{Device: ids[i], MAC: macOf[a.Interface], Interface: a.Interface, Source: o.Source, Method: "interface"})
			}
		}
		for _, e := range o.ARP {
			mac := NormalizeMAC(e.MAC)
			if !e.Complete || mac == "" || virtualRouterMAC(mac) || HostLocalInterface(e.Interface) {
				continue
			}
			ip, ok := usable(e.IP)
			if !ok {
				continue
			}
			dev := b.byMAC[mac]
			if dev == "" {
				dev = "mac-" + strings.ReplaceAll(mac, ":", "")
			}
			add(ip, AddressClaim{Device: dev, MAC: mac, Interface: e.Interface, Source: o.Source, Method: "arp"})
		}
	}
	var out []AddressConflict
	for ip, cs := range claims {
		devs := map[string]bool{}
		arp := map[string]bool{}
		for _, c := range cs {
			devs[c.Device] = true
			if c.Method == "arp" {
				arp[c.Device] = true
			}
		}
		if len(devs) < 2 || len(arp) == 0 {
			continue
		}
		slices.SortFunc(cs, func(x, y AddressClaim) int {
			return cmp.Or(cmp.Compare(x.Device, y.Device), cmp.Compare(x.Source, y.Source), cmp.Compare(x.Method, y.Method))
		})
		out = append(out, AddressConflict{Address: ip, Claims: cs})
	}
	slices.SortFunc(out, func(x, y AddressConflict) int { return compareAddr(x.Address, y.Address) })
	return out
}

// duplicateIPs warns about every address conflict: an IP answering from
// two MACs is a duplicate address, a stale ARP entry after a move, or
// proxy ARP.
func (c *checker) duplicateIPs() []Finding {
	var out []Finding
	for _, ac := range c.s.AddressConflicts {
		var who []string
		var owner string
		seen := map[string]bool{}
		for _, cl := range ac.Claims {
			if owner == "" && c.managed(cl.Device) {
				owner = cl.Device
			}
			if seen[cl.Device] {
				continue
			}
			seen[cl.Device] = true
			w := c.label(cl.Device)
			if w == ac.Address || w == cl.MAC {
				w = "an unknown device"
			}
			if cl.MAC != "" {
				w += " (" + cl.MAC + ")"
			}
			who = append(who, w)
		}
		dev := ""
		if owner != "" {
			dev = c.who(owner)
		}
		claims := make([]map[string]any, len(ac.Claims))
		for i, cl := range ac.Claims {
			claims[i] = map[string]any{"device": c.label(cl.Device), "mac": cl.MAC, "interface": cl.Interface, "source": cl.Source, "method": cl.Method}
		}
		out = append(out, Finding{ID: CheckDuplicateIP, Status: statusWarn, Device: dev,
			Message: fmt.Sprintf("%s is claimed by %s (duplicate address, stale ARP after a move, or proxy ARP)", ac.Address, strings.Join(who, " and ")),
			Details: map[string]any{"address": ac.Address, "claims": claims}})
	}
	if len(out) > 0 {
		return out
	}
	return []Finding{{ID: CheckDuplicateIP, Status: statusPass, Message: "no address answers from more than one device"}}
}

// hostPort is one host interface plugged into a managed switch port.
type hostPort struct {
	link     Link
	host     string // device ID
	hostIf   Interface
	sw       string
	swIf     Interface
	inferred bool
}

// hostPorts pairs managed hosts' interfaces with the managed switch or
// router ports they plug into, from discovery links and, for hosts
// without LLDP, the switch's MAC table (inferred links).
func (c *checker) hostPorts() []hostPort {
	host := func(id string) bool {
		d := c.devs[id]
		return d != nil && d.Managed && (d.Role == RoleHost || d.Role == RoleK8sNode)
	}
	infra := func(id string) bool {
		d := c.devs[id]
		return d != nil && d.Managed && d.Infra()
	}
	var out []hostPort
	for _, l := range c.s.Links {
		if l.Kind != LinkPhysical && l.Kind != LinkLAG || l.Confidence == Assumed {
			continue
		}
		h, s := l.A, l.B
		if !host(h.Device) {
			h, s = l.B, l.A
		}
		if !host(h.Device) || !infra(s.Device) {
			continue
		}
		swIf, ok := c.iface(s.Device, s.Interface)
		if !ok {
			continue
		}
		hostIf, ok := c.iface(h.Device, h.Interface)
		if !ok {
			hostIf, ok = c.ifaceByMAC(h.Device, h.MAC)
		}
		if !ok {
			continue
		}
		out = append(out, hostPort{link: l, host: h.Device, hostIf: hostIf, sw: s.Device, swIf: swIf, inferred: l.Confidence == Inferred})
	}
	return out
}

// ifaceByMAC finds a device's interface by MAC, preferring a bond (its
// members carry the bond's MAC) and then a NIC.
func (c *checker) ifaceByMAC(dev, mac string) (Interface, bool) {
	d := c.devs[dev]
	mac = NormalizeMAC(mac)
	if d == nil || mac == "" {
		return Interface{}, false
	}
	var best Interface
	found := false
	for _, i := range d.Interfaces {
		if NormalizeMAC(i.MAC) != mac || i.VLANID > 0 {
			continue
		}
		switch {
		case len(i.Members) > 0:
			return i, true
		case !found || i.Type == "ethernet":
			best, found = i, true
		}
	}
	return best, found
}

// hostVLANs are the VLAN IDs the host tags on port: VLAN interfaces on
// it, on its bond, or on the bridge it is a port of.
func (c *checker) hostVLANs(dev string, port Interface) []int {
	d := c.devs[dev]
	parents := map[string]bool{port.Name: true}
	if port.Bridge != "" {
		parents[port.Bridge] = true
	}
	for _, i := range d.Interfaces {
		if slices.Contains(i.Members, port.Name) {
			parents[i.Name] = true
			if i.Bridge != "" {
				parents[i.Bridge] = true
			}
		}
	}
	var out []int
	for _, i := range d.Interfaces {
		if i.VLANID > 0 && parents[i.Parent] && !slices.Contains(out, i.VLANID) {
			out = append(out, i.VLANID)
		}
	}
	slices.Sort(out)
	return out
}

// switchTagged is the VLANs a switch port carries tagged, and whether the
// switch's VLAN table lists tagged ports at all.
func (c *checker) switchTagged(dev string, port Interface) (vlans []int, known bool) {
	for _, v := range c.devs[dev].VLANs {
		if len(v.Tagged) > 0 {
			known = true
		}
		if slices.ContainsFunc(v.Tagged, func(p string) bool { return sameInterface(p, port.Name) }) && !slices.Contains(vlans, v.ID) {
			vlans = append(vlans, v.ID)
		}
	}
	slices.Sort(vlans)
	return vlans, known
}

// hostUplinks compares each host port with its switch port: VLANs the
// host tags must be tagged on the switch port, and on links known only
// from the MAC table the host MTU must not exceed the switch port's (links that a
// discovery protocol confirms are covered by topology.mtu-mismatch).
// Problems fail on discovery links and warn on inferred ones, which may
// cross an unmanaged switch.
func (c *checker) hostUplinks() []Finding {
	ports := c.hostPorts()
	var vlanBad, mtuBad []Finding
	vlanCompared, mtuCompared := 0, 0
	for _, p := range ports {
		status := statusFail
		via := ""
		if p.inferred {
			status, via = statusWarn, " (link inferred from the switch MAC table)"
		}
		hEnd, sEnd := end(c.label(p.host), p.hostIf.Name), end(c.label(p.sw), p.swIf.Name)
		if hv := c.hostVLANs(p.host, p.hostIf); len(hv) > 0 {
			if sv, known := c.switchTagged(p.sw, p.swIf); known {
				vlanCompared++
				var parts []string
				if miss := missing(hv, sv); len(miss) > 0 {
					var untagged, absent []int
					for _, id := range miss {
						if id == p.swIf.PVID {
							untagged = append(untagged, id)
						} else {
							absent = append(absent, id)
						}
					}
					if len(absent) > 0 {
						parts = append(parts, fmt.Sprintf("VLAN %s not tagged on %s", joinInts(absent), sEnd))
					}
					if len(untagged) > 0 {
						parts = append(parts, fmt.Sprintf("VLAN %s is the native (untagged) VLAN of %s, but %s expects it tagged", joinInts(untagged), sEnd, hEnd))
					}
				}
				if len(parts) > 0 {
					vlanBad = append(vlanBad, Finding{ID: CheckHostVLAN, Status: status, Device: c.who(p.host),
						Message: fmt.Sprintf("%s tags VLAN %s: %s%s", hEnd, joinInts(hv), strings.Join(parts, "; "), via),
						Details: map[string]any{"host": hEnd, "switch": sEnd, "host_vlans": hv, "switch_tagged": sv, "switch_pvid": p.swIf.PVID, "confidence": string(p.link.Confidence)}})
				}
			}
		}
		if !p.inferred {
			continue
		}
		// L2 MTU leaves room for the Ethernet and VLAN headers, so the
		// server's MTU is compared with the port's MTU, as
		// topology.mtu-mismatch does.
		limit := p.swIf.MTU
		if p.hostIf.MTU == 0 || limit == 0 {
			continue
		}
		mtuCompared++
		if p.hostIf.MTU > limit {
			mtuBad = append(mtuBad, Finding{ID: CheckHostMTU, Status: statusWarn, Device: c.who(p.host),
				Message: fmt.Sprintf("%s has MTU %d, above the MTU %d of %s: large frames are dropped%s", hEnd, p.hostIf.MTU, limit, sEnd, via),
				Details: map[string]any{"host": hEnd, "switch": sEnd, "host_mtu": p.hostIf.MTU, "switch_limit": limit, "confidence": string(p.link.Confidence)}})
		}
	}
	out := summarize(CheckHostVLAN, vlanBad, vlanCompared, "host VLAN tagging")
	return append(out, summarize(CheckHostMTU, mtuBad, mtuCompared, "host MTU (on MAC-table links)")...)
}
