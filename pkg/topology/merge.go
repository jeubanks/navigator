package topology

import (
	"slices"
	"strings"
)

// Merge combines observations that describe the same device, for example
// one switch read over both RouterOS SSH and SNMP. Two observations are
// the same device when they share a serial number, a chassis MAC or an
// identity name. The first observation of a group wins for identity
// fields; tables are unioned. Sources lists the targets behind each merged
// observation, in the same order as the result.
func Merge(obs []*Observations) (merged []*Observations, sources [][]string) {
	parent := make([]int, len(obs))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if ra > rb {
			ra, rb = rb, ra
		}
		parent[rb] = ra
	}
	byKey := map[string]int{}
	for i, o := range obs {
		if o == nil {
			continue
		}
		var keys []string
		if s := strings.TrimSpace(o.Device.Serial); s != "" {
			keys = append(keys, "serial:"+strings.ToLower(s))
		}
		if m := NormalizeMAC(o.Device.ChassisMAC); m != "" {
			keys = append(keys, "mac:"+m)
		}
		if n := normName(o.Device.Name); n != "" {
			keys = append(keys, "name:"+n)
		}
		for _, k := range keys {
			if j, ok := byKey[k]; ok {
				union(i, j)
			} else {
				byKey[k] = i
			}
		}
	}
	groups := map[int][]int{}
	var roots []int
	for i, o := range obs {
		if o == nil {
			continue
		}
		r := find(i)
		if _, ok := groups[r]; !ok {
			roots = append(roots, r)
		}
		groups[r] = append(groups[r], i)
	}
	for _, r := range roots {
		var group []*Observations
		var src []string
		for _, i := range groups[r] {
			group = append(group, obs[i])
			if !slices.Contains(src, obs[i].Source) {
				src = append(src, obs[i].Source)
			}
		}
		merged = append(merged, mergeGroup(group))
		sources = append(sources, src)
	}
	return merged, sources
}

func mergeGroup(g []*Observations) *Observations {
	if len(g) == 1 {
		return g[0]
	}
	out := *g[0]
	out.Interfaces = slices.Clone(out.Interfaces)
	out.Addresses = slices.Clone(out.Addresses)
	out.Neighbors = slices.Clone(out.Neighbors)
	out.FDB = slices.Clone(out.FDB)
	out.ARP = slices.Clone(out.ARP)
	out.VLANs = slices.Clone(out.VLANs)
	out.Routes = slices.Clone(out.Routes)
	out.LAGs = slices.Clone(out.LAGs)
	out.Device.MACs = slices.Clone(out.Device.MACs)
	for _, o := range g[1:] {
		d := &out.Device
		d.Name = first(d.Name, o.Device.Name)
		if d.Role == "" || d.Role == RoleUnknown {
			d.Role = o.Device.Role
		}
		d.Vendor = first(d.Vendor, o.Device.Vendor)
		d.Model = first(d.Model, o.Device.Model)
		d.Serial = first(d.Serial, o.Device.Serial)
		d.OS = first(d.OS, o.Device.OS)
		d.Version = first(d.Version, o.Device.Version)
		d.ChassisMAC = first(d.ChassisMAC, o.Device.ChassisMAC)
		for _, m := range o.Device.MACs {
			if !slices.Contains(d.MACs, m) {
				d.MACs = append(d.MACs, m)
			}
		}
		if o.Seen.After(out.Seen) {
			out.Seen = o.Seen
		}
		for _, x := range o.Interfaces {
			i := slices.IndexFunc(out.Interfaces, func(y Interface) bool { return sameInterface(x.Name, y.Name) })
			if i < 0 {
				out.Interfaces = append(out.Interfaces, x)
				continue
			}
			mergeInterface(&out.Interfaces[i], x)
		}
		for _, x := range o.Addresses {
			if !slices.ContainsFunc(out.Addresses, func(y Address) bool { return y.Address == x.Address }) {
				out.Addresses = append(out.Addresses, x)
			}
		}
		for _, x := range o.Neighbors {
			i := slices.IndexFunc(out.Neighbors, func(y Neighbor) bool {
				return sameInterface(x.LocalInterface, y.LocalInterface) && normName(x.Identity) == normName(y.Identity)
			})
			if i < 0 {
				out.Neighbors = append(out.Neighbors, x)
				continue
			}
			n := &out.Neighbors[i]
			n.RemoteInterface = first(n.RemoteInterface, x.RemoteInterface)
			n.Address = first(n.Address, x.Address)
			n.MAC = first(n.MAC, x.MAC)
			n.Platform = first(n.Platform, x.Platform)
			n.Version = first(n.Version, x.Version)
			n.Board = first(n.Board, x.Board)
			n.SystemDesc = first(n.SystemDesc, x.SystemDesc)
			for _, m := range x.Methods {
				if !slices.Contains(n.Methods, m) {
					n.Methods = append(n.Methods, m)
				}
			}
			for _, c := range x.Capabilities {
				if !slices.Contains(n.Capabilities, c) {
					n.Capabilities = append(n.Capabilities, c)
				}
			}
		}
		for _, x := range o.FDB {
			if !slices.ContainsFunc(out.FDB, func(y FDBEntry) bool {
				return NormalizeMAC(x.MAC) == NormalizeMAC(y.MAC) && x.VLAN == y.VLAN && sameInterface(x.Interface, y.Interface)
			}) {
				out.FDB = append(out.FDB, x)
			}
		}
		for _, x := range o.ARP {
			if !slices.ContainsFunc(out.ARP, func(y ARPEntry) bool { return x.IP == y.IP }) {
				out.ARP = append(out.ARP, x)
			}
		}
		for _, x := range o.VLANs {
			if !slices.ContainsFunc(out.VLANs, func(y VLAN) bool { return x.ID == y.ID && x.Bridge == y.Bridge }) {
				out.VLANs = append(out.VLANs, x)
			}
		}
		for _, x := range o.Routes {
			if !slices.ContainsFunc(out.Routes, func(y Route) bool {
				return x.Destination == y.Destination && x.Gateway == y.Gateway && x.Table == y.Table
			}) {
				out.Routes = append(out.Routes, x)
			}
		}
		for _, x := range o.LAGs {
			if !slices.ContainsFunc(out.LAGs, func(y LAG) bool { return sameInterface(x.Name, y.Name) }) {
				out.LAGs = append(out.LAGs, x)
			}
		}
		if out.Routing == nil {
			out.Routing = o.Routing
		}
	}
	return &out
}

func mergeInterface(dst *Interface, src Interface) {
	dst.Type = first(dst.Type, src.Type)
	dst.MAC = first(dst.MAC, src.MAC)
	dst.Duplex = first(dst.Duplex, src.Duplex)
	dst.Bridge = first(dst.Bridge, src.Bridge)
	dst.Parent = first(dst.Parent, src.Parent)
	dst.Comment = first(dst.Comment, src.Comment)
	dst.FrameTypes = first(dst.FrameTypes, src.FrameTypes)
	dst.STPState = first(dst.STPState, src.STPState)
	dst.STPRole = first(dst.STPRole, src.STPRole)
	if dst.MTU == 0 {
		dst.MTU = src.MTU
	}
	if dst.L2MTU == 0 {
		dst.L2MTU = src.L2MTU
	}
	if dst.Speed == 0 {
		dst.Speed = src.Speed
	}
	if dst.PVID == 0 {
		dst.PVID = src.PVID
	}
	if dst.VLANID == 0 {
		dst.VLANID = src.VLANID
	}
	if len(dst.Members) == 0 {
		dst.Members = src.Members
	}
	dst.Running = dst.Running || src.Running
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
