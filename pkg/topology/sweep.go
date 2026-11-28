package topology

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// SweptHost is a device an unauthenticated sweep found: what it answered,
// not what a managed device reported about it.
type SweptHost struct {
	Address  string   `json:"address,omitempty" yaml:"address,omitempty"`
	MAC      string   `json:"mac,omitempty" yaml:"mac,omitempty"`
	Name     string   `json:"name,omitempty" yaml:"name,omitempty"`
	Role     Role     `json:"role,omitempty" yaml:"role,omitempty"`
	Vendor   string   `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Platform string   `json:"platform,omitempty" yaml:"platform,omitempty"`
	Model    string   `json:"model,omitempty" yaml:"model,omitempty"`
	OS       string   `json:"os,omitempty" yaml:"os,omitempty"`
	Version  string   `json:"version,omitempty" yaml:"version,omitempty"`
	Methods  []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	Detail   string   `json:"detail,omitempty" yaml:"detail,omitempty"`
	// Via is the address of the device to hang the host off when no
	// managed device places it: the default gateway of its subnet. The
	// link is assumed.
	Via string `json:"via,omitempty" yaml:"via,omitempty"`
}

// addSwept merges swept hosts into the map. A host a managed device
// already placed (by MAC, else address) gains what the sweep learned; a
// new one becomes an unmanaged device, hung off its gateway with an
// assumed link when it has one.
func (b *builder) addSwept(hosts []SweptHost, links []Link, seen time.Time) []Link {
	linked := map[string]bool{}
	for _, l := range links {
		linked[l.A.Device], linked[l.B.Device] = true, true
		for _, h := range l.Hosts {
			linked[h.Device] = true
		}
	}
	ev := func(h SweptHost) Evidence {
		return Evidence{Source: "sweep", Method: strings.Join(h.Methods, ","), Detail: h.Detail, Seen: seen}
	}
	var ids []string
	for _, h := range hosts {
		mac := NormalizeMAC(h.MAC)
		addr := ""
		if a, err := netip.ParseAddr(h.Address); err == nil {
			addr = a.String()
		}
		id := b.lookup("", mac, addr)
		if id == "" && h.Name != "" {
			if x := b.lookup(h.Name, "", ""); x != "" && !b.devs[x].Managed {
				id = x
			}
		}
		if id == "" {
			name := first(h.Name, first(addr, mac))
			if name == "" {
				ids = append(ids, "")
				continue
			}
			d := &Device{ID: slug(name), Name: name, Role: RoleUnknown}
			if mac != "" && h.Name == "" && addr == "" {
				d.ID = "mac-" + strings.ReplaceAll(mac, ":", "")
			}
			id = b.add(d).ID
		}
		d := b.devs[id]
		if !d.Managed {
			if h.Name != "" && (d.Name == "" || d.Name == addr || NormalizeMAC(d.Name) != "") {
				d.Name = h.Name
				if n := normName(h.Name); n != "" {
					if _, ok := b.byName[n]; !ok {
						b.byName[n] = id
					}
				}
			}
			if h.Role != "" && h.Role != RoleUnknown && (d.Role == "" || d.Role == RoleUnknown || d.Role == RoleHost && h.Role != RoleHost) {
				d.Role = h.Role
			}
			d.Vendor = first(d.Vendor, h.Vendor)
			d.Platform = first(d.Platform, h.Platform)
			d.Model = first(d.Model, h.Model)
			d.OS = first(d.OS, h.OS)
			d.Version = first(d.Version, h.Version)
		}
		if mac != "" && !slices.Contains(d.MACs, mac) {
			d.MACs = append(d.MACs, mac)
			if _, ok := b.byMAC[mac]; !ok {
				b.byMAC[mac] = id
			}
		}
		if addr != "" && !slices.Contains(d.Addresses, addr) && !d.Managed {
			d.Addresses = append(d.Addresses, addr)
		}
		if addr != "" {
			if _, ok := b.byAddr[addr]; !ok {
				b.byAddr[addr] = id
			}
		}
		d.Evidence = append(d.Evidence, ev(h))
		ids = append(ids, id)
	}
	for i, h := range hosts {
		id := ids[i]
		if id == "" || linked[id] || h.Via == "" {
			continue
		}
		gw := b.byAddr[h.Via]
		if gw == "" || gw == id {
			continue
		}
		links = append(links, Link{
			A: Endpoint{Device: gw, Managed: b.devs[gw].Managed}, B: Endpoint{Device: id, MAC: NormalizeMAC(h.MAC), Address: h.Address},
			Kind: LinkLogical, Confidence: Assumed,
			Evidence: []Evidence{{Source: "sweep", Method: strings.Join(h.Methods, ","), Detail: "on the subnet of gateway " + h.Via + "; no switch shows its port", Seen: seen}},
		})
		linked[id] = true
	}
	return links
}
