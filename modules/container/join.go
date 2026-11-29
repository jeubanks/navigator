package container

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Cross-target check IDs: they need the site's saved map.
const (
	CheckSwitchMTU  = "container.switch-mtu"
	CheckLANOverlap = "container.lan-overlap"
)

const joinKey = "container"

// joinData is what the joiner needs from one host.
type joinData struct {
	Host      string       `json:"host,omitempty"`
	Uplink    string       `json:"uplink,omitempty"`
	UplinkMTU int          `json:"uplink_mtu,omitempty"`
	MaxMTU    []joinMTU    `json:"container_mtus,omitempty"` // bridge-networked containers read by the collector
	Subnets   []joinSubnet `json:"subnets,omitempty"`
}

type joinMTU struct {
	Container string `json:"container"`
	MTU       int    `json:"mtu"`
}

type joinSubnet struct {
	Network string `json:"network"`
	Subnet  string `json:"subnet"`
}

func (h *host) attachJoin(out []module.CheckResult) {
	if len(out) == 0 {
		return
	}
	d := joinData{Host: h.probe.hostname, Uplink: h.uplink, UplinkMTU: h.uplinkMTU}
	for _, s := range h.snaps {
		if !rootful(s.Runtime) {
			continue
		}
		for _, n := range s.Networks {
			for _, sn := range n.Subnets {
				d.Subnets = append(d.Subnets, joinSubnet{Network: s.Runtime.ID + " network " + n.Name, Subnet: sn})
			}
		}
		for i := range s.Containers {
			c := &s.Containers[i]
			if !c.Running() || userNet(c.NetworkMode) || c.Netns == nil {
				continue
			}
			best := 0
			for _, ifc := range c.Netns.Interfaces {
				if ifc.Name != "lo" && ifc.Up && ifc.MTU > best {
					best = ifc.MTU
				}
			}
			if best > 0 {
				d.MaxMTU = append(d.MaxMTU, joinMTU{Container: s.Runtime.ID + "/" + c.Name, MTU: best})
			}
		}
	}
	var m map[string]any
	if b, err := json.Marshal(d); err == nil && json.Unmarshal(b, &m) == nil {
		if out[0].Details == nil {
			out[0].Details = map[string]any{}
		}
		out[0].Details[joinKey] = m
	}
}

func joinOf(checks []module.CheckResult) (*joinData, bool) {
	for _, c := range checks {
		raw, ok := c.Details[joinKey]
		if !ok {
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return nil, false
		}
		var d joinData
		if json.Unmarshal(b, &d) != nil {
			return nil, false
		}
		return &d, true
	}
	return nil, false
}

// Join implements module.Joiner: it carries container MTUs and subnets
// through the saved map, to the switch port each host plugs into and to
// the addresses other devices use.
func (*Module) Join(in module.JoinInput) []module.CheckResult {
	if in.Map == nil {
		return nil
	}
	snap := in.Map
	var out []module.CheckResult
	for _, tc := range in.Targets {
		d, ok := joinOf(tc.Checks)
		if !ok {
			continue
		}
		dev := deviceOf(snap, tc.Target.Name)
		if dev == nil {
			continue
		}
		if r, ok := switchMTU(snap, dev, d); ok {
			r.Target, r.Module = tc.Target.Name, "container"
			out = append(out, r)
		}
		if len(d.Subnets) > 0 {
			r := lanOverlap(snap, dev, d)
			r.Target, r.Module = tc.Target.Name, "container"
			out = append(out, r)
		}
	}
	return out
}

func deviceOf(s *topology.Snapshot, target string) *topology.Device {
	for i := range s.Devices {
		for _, t := range s.Devices[i].Targets {
			if t == target {
				return &s.Devices[i]
			}
		}
	}
	return nil
}

// switchMTU finds the port at the other end of the host's uplink and
// compares it with what the containers send.
func switchMTU(s *topology.Snapshot, host *topology.Device, d *joinData) (module.CheckResult, bool) {
	if len(d.MaxMTU) == 0 {
		return module.CheckResult{}, false
	}
	var peer topology.Endpoint
	for _, l := range s.Links {
		a, b := l.A, l.B
		if b.Device == host.ID {
			a, b = b, a
		}
		if a.Device != host.ID || b.Device == host.ID || b.Interface == "" {
			continue
		}
		if d.Uplink == "" || strings.EqualFold(a.Interface, d.Uplink) {
			peer = b
			break
		}
	}
	if peer.Device == "" {
		return module.CheckResult{}, false
	}
	var portMTU int
	name := peer.Device
	for _, dev := range s.Devices {
		if dev.ID != peer.Device {
			continue
		}
		name = dev.Name
		for _, i := range dev.Interfaces {
			if strings.EqualFold(i.Name, peer.Interface) {
				portMTU = i.MTU
			}
		}
	}
	if portMTU == 0 {
		return module.CheckResult{}, false
	}
	r := module.CheckResult{ID: CheckSwitchMTU, Status: module.StatusPass,
		Message: fmt.Sprintf("containers fit %s %s (MTU %d)", name, peer.Interface, portMTU)}
	var bad []string
	for _, c := range d.MaxMTU {
		if c.MTU > portMTU {
			bad = append(bad, fmt.Sprintf("%s (MTU %d)", c.Container, c.MTU))
		}
	}
	if len(bad) > 0 {
		r.Status = module.StatusFail
		r.Message = fmt.Sprintf("%s send larger frames than %s %s carries (MTU %d): large packets leaving the host are dropped", strings.Join(bad, ", "), name, peer.Interface, portMTU)
	}
	return r, true
}

// lanOverlap reports devices elsewhere in the map whose addresses fall in
// one of this host's container networks: containers there cannot reach
// them, because the host routes the range to its bridge.
func lanOverlap(s *topology.Snapshot, host *topology.Device, d *joinData) module.CheckResult {
	var notes []string
	for _, sn := range d.Subnets {
		p, err := netip.ParsePrefix(sn.Subnet)
		if err != nil {
			continue
		}
		p = p.Masked()
		for _, dev := range s.Devices {
			if dev.ID == host.ID || dev.Role == topology.RoleContainer {
				continue
			}
			for _, a := range dev.Addresses {
				ip, err := netip.ParseAddr(a)
				if err == nil && p.Contains(ip) && !ip.IsLoopback() {
					notes = append(notes, fmt.Sprintf("%s (%s) is inside %s %s: containers on it cannot reach it", dev.Name, a, sn.Network, p))
				}
			}
		}
	}
	r := module.CheckResult{ID: CheckLANOverlap, Status: module.StatusPass, Message: fmt.Sprintf("%d container subnets are clear of the addresses in the map", len(d.Subnets))}
	if len(notes) > 0 {
		r.Status, r.Message = module.StatusFail, strings.Join(notes, "; ")
		r.Details = map[string]any{"problems": notes}
	}
	return r
}
