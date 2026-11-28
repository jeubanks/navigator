// Package netcheck holds checks over the vendor-neutral routing and LAG
// model in pkg/topology, so every module that fills it (RouterOS, Linux,
// later SNMP) reports BGP, OSPF and bond problems the same way. The caller
// sets Module and Target on the results.
package netcheck

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// BGP fails when an enabled peer's session is not established. id is the
// check ID, such as "mikrotik.bgp".
func BGP(id string, peers []topology.BGPPeer) module.CheckResult {
	r := module.CheckResult{ID: id}
	var down []string
	enabled, up := 0, 0
	for _, p := range peers {
		if p.Disabled {
			continue
		}
		enabled++
		if p.Established {
			up++
			continue
		}
		state := p.State
		if state == "" {
			state = "not established"
		}
		down = append(down, fmt.Sprintf("%s %s", peerName(p), state))
	}
	switch {
	case enabled == 0:
		r.Status, r.Message = module.StatusSkip, "no BGP peers configured"
	case len(down) > 0:
		r.Status = module.StatusFail
		r.Message = fmt.Sprintf("%d of %d BGP sessions down: %s", len(down), enabled, strings.Join(down, ", "))
		r.Details = map[string]any{"down": down, "established": up, "peers": enabled}
	default:
		r.Status = module.StatusPass
		r.Message = fmt.Sprintf("%d BGP sessions established", up)
		r.Details = map[string]any{"established": up, "peers": enabled}
	}
	return r
}

func peerName(p topology.BGPPeer) string {
	name := p.RemoteAddress
	if p.Name != "" && p.Name != p.RemoteAddress {
		name = p.Name + " (" + p.RemoteAddress + ")"
	}
	if p.VRF != "" && p.VRF != "default" && p.VRF != "main" {
		name += " vrf " + p.VRF
	}
	return name
}

// OSPF fails when a neighbour is not Full. Two DROthers on a broadcast
// network stay in 2-Way by design, so 2-Way passes when neither end is DR
// or BDR, and warns when that cannot be told.
func OSPF(id string, o *topology.OSPF) module.CheckResult {
	r := module.CheckResult{ID: id}
	if o == nil || (len(o.Instances) == 0 && len(o.Neighbors) == 0) {
		r.Status, r.Message = module.StatusSkip, "OSPF not configured"
		return r
	}
	ifState := map[string]string{}
	for _, i := range o.Interfaces {
		ifState[i.Interface] = topology.NormalizeOSPFState(i.State)
	}
	status := module.StatusPass
	var bad []string
	full, twoWay := 0, 0
	for _, n := range o.Neighbors {
		st := topology.NormalizeOSPFState(n.State)
		who := n.RouterID
		if who == "" {
			who = n.Address
		}
		if n.Interface != "" {
			who += " on " + n.Interface
		}
		switch st {
		case "full":
			full++
		case "2-way":
			role := topology.NormalizeOSPFState(n.Role)
			mine := ifState[n.Interface]
			switch {
			case role == "drother" && mine == "drother":
				twoWay++
			case role == "" || mine == "":
				if status != module.StatusFail {
					status = module.StatusWarn
				}
				bad = append(bad, who+" 2-Way (cannot tell whether DR/BDR is involved)")
			default:
				status = module.StatusFail
				bad = append(bad, who+" stuck in 2-Way with a DR or BDR")
			}
		default:
			status = module.StatusFail
			bad = append(bad, who+" "+st)
		}
	}
	det := map[string]any{"neighbors": len(o.Neighbors), "full": full}
	if twoWay > 0 {
		det["two_way_drother"] = twoWay
	}
	switch {
	case len(bad) > 0:
		r.Message = "OSPF neighbours not Full: " + strings.Join(bad, ", ")
		det["problems"] = bad
	case len(o.Neighbors) == 0:
		status = module.StatusWarn
		r.Message = "OSPF runs but has no neighbours"
	default:
		r.Message = fmt.Sprintf("%d OSPF neighbours Full", full)
		if twoWay > 0 {
			r.Message += fmt.Sprintf(", %d DROther in 2-Way", twoWay)
		}
	}
	r.Status, r.Details = status, det
	return r
}

// LAGs checks every bond: a LACP bond fails when no member is aggregated
// or fewer than min-links are, and warns when a member is down, not
// aggregated, or sees a different partner (the members land on different
// switches without MLAG). Other modes warn on a down member and fail when
// all are down.
func LAGs(id string, lags []topology.LAG) module.CheckResult {
	r := module.CheckResult{ID: id}
	if len(lags) == 0 {
		r.Status, r.Message = module.StatusSkip, "no bonds"
		return r
	}
	status := module.StatusPass
	worse := func(s module.Status) {
		if s == module.StatusFail || (s == module.StatusWarn && status == module.StatusPass) {
			status = s
		}
	}
	var notes []string
	for _, l := range lags {
		up, agg, known := 0, 0, false
		partners := []string{}
		for _, m := range l.Members {
			if m.LinkUp {
				up++
			} else {
				worse(module.StatusWarn)
				notes = append(notes, fmt.Sprintf("%s member %s link down", l.Name, m.Interface))
				continue
			}
			if m.Aggregated != nil {
				known = true
				if *m.Aggregated {
					agg++
				} else if l.LACP() {
					worse(module.StatusWarn)
					notes = append(notes, fmt.Sprintf("%s member %s not aggregated", l.Name, m.Interface))
				}
			}
			if l.LACP() && !topology.NoPartner(m.PartnerSystem) && !slices.Contains(partners, m.PartnerSystem) {
				partners = append(partners, m.PartnerSystem)
			}
		}
		switch {
		case len(l.Members) == 0:
			worse(module.StatusWarn)
			notes = append(notes, l.Name+" has no members")
		case up == 0:
			worse(module.StatusFail)
			notes = append(notes, l.Name+" has no member up")
		case l.LACP() && known && agg == 0:
			worse(module.StatusFail)
			notes = append(notes, l.Name+": no member aggregated (no LACP partner?)")
		case l.LACP() && known && l.MinLinks > 0 && agg < l.MinLinks:
			worse(module.StatusFail)
			notes = append(notes, fmt.Sprintf("%s: %d aggregated, min-links %d", l.Name, agg, l.MinLinks))
		}
		if len(partners) > 1 {
			worse(module.StatusWarn)
			notes = append(notes, fmt.Sprintf("%s members see different LACP partners %s", l.Name, strings.Join(partners, ", ")))
		}
	}
	r.Status = status
	if len(notes) == 0 {
		r.Message = fmt.Sprintf("%d bonds healthy", len(lags))
		return r
	}
	r.Message = strings.Join(notes, "; ")
	r.Details = map[string]any{"problems": notes}
	return r
}
