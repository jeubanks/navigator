package topology

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Schema versions the snapshot format.
const Schema = "nav.topology/v1"

// RoleSegment marks an unmanaged segment: several hosts behind one switch
// port, through a switch or hypervisor bridge nav cannot read.
const RoleSegment Role = "segment"

// Snapshot is a network map: devices and links as seen at one time.
type Snapshot struct {
	Schema     string    `json:"schema" yaml:"schema"`
	Network    string    `json:"network,omitempty" yaml:"network,omitempty"`
	StartedAt  time.Time `json:"started_at" yaml:"started_at"`
	FinishedAt time.Time `json:"finished_at" yaml:"finished_at"`
	// Root is the device the tree view starts from: the default gateway
	// when one is known.
	Root    string   `json:"root,omitempty" yaml:"root,omitempty"`
	Devices []Device `json:"devices" yaml:"devices"`
	Links   []Link   `json:"links" yaml:"links"`
	// SelfLinks are signs of a layer 2 loop: a device that hears its own
	// discovery frames on one of its ports, or learns one of its own MACs
	// there. They are not drawn; topology.loop reports them.
	SelfLinks []Link `json:"self_links,omitempty" yaml:"self_links,omitempty"`
	// AddressConflicts are IP addresses that more than one device claims
	// or answers ARP for; topology.duplicate-ip reports them.
	AddressConflicts []AddressConflict `json:"address_conflicts,omitempty" yaml:"address_conflicts,omitempty"`
	Warnings         []string          `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// Device is one node of the map. Unknown fields are empty.
type Device struct {
	ID        string   `json:"id" yaml:"id"`
	Name      string   `json:"name" yaml:"name"`
	Role      Role     `json:"role" yaml:"role"`
	Vendor    string   `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	Platform  string   `json:"platform,omitempty" yaml:"platform,omitempty"`
	Model     string   `json:"model,omitempty" yaml:"model,omitempty"`
	OS        string   `json:"os,omitempty" yaml:"os,omitempty"`
	Version   string   `json:"version,omitempty" yaml:"version,omitempty"`
	Serial    string   `json:"serial,omitempty" yaml:"serial,omitempty"`
	MACs      []string `json:"macs,omitempty" yaml:"macs,omitempty"`
	Addresses []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	// Targets lists the inventory targets that read this device.
	Targets []string `json:"targets,omitempty" yaml:"targets,omitempty"`
	// Managed is true when nav read the device with credentials.
	Managed    bool        `json:"managed" yaml:"managed"`
	Interfaces []Interface `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	// VLANs and LAGs are a managed device's bridge VLAN table and bonds,
	// kept for the topology checks.
	VLANs []VLAN `json:"vlans,omitempty" yaml:"vlans,omitempty"`
	LAGs  []LAG  `json:"lags,omitempty" yaml:"lags,omitempty"`
	// Hosts counts the devices inside a segment.
	Hosts    int        `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Evidence []Evidence `json:"evidence,omitempty" yaml:"evidence,omitempty"`
}

// Label is the device's display name.
func (d Device) Label() string {
	if d.Name != "" {
		return d.Name
	}
	return d.ID
}

// Infra reports whether d is a router, switch or access point.
func (d Device) Infra() bool {
	return d.Role == RoleRouter || d.Role == RoleSwitch || d.Role == RoleAP
}

// Leaf reports whether d is an unmanaged end host: shown collapsed in the
// text and Mermaid views unless hosts are asked for.
func (d Device) Leaf() bool {
	return !d.Managed && !d.Infra() && d.Role != RoleSegment
}

// Device returns the device with the given ID.
func (s *Snapshot) Device(id string) (Device, bool) {
	i := slices.IndexFunc(s.Devices, func(d Device) bool { return d.ID == id })
	if i < 0 {
		return Device{}, false
	}
	return s.Devices[i], true
}

// Find returns the device whose ID, name, target, address or MAC is ref.
func (s *Snapshot) Find(ref string) (Device, bool) {
	n, mac := normName(ref), NormalizeMAC(ref)
	for _, d := range s.Devices {
		if d.ID == ref || normName(d.Name) == n || slices.Contains(d.Targets, ref) ||
			slices.Contains(d.Addresses, ref) || (mac != "" && slices.Contains(d.MACs, mac)) {
			return d, true
		}
	}
	return Device{}, false
}

// Counts returns how many links have each confidence.
func (s *Snapshot) Counts() map[Confidence]int {
	out := map[Confidence]int{}
	for _, l := range s.Links {
		out[l.Confidence]++
	}
	return out
}

// BuildOptions tune Build.
type BuildOptions struct {
	Network string
	// Root names the device the tree starts from (ID, name, target or
	// address). Empty picks the default gateway.
	Root      string
	StartedAt time.Time
	Warnings  []string
	// Hosts are what an unauthenticated sweep found; Gateway is the
	// sweeping machine's default gateway, the root when no default route
	// of a managed device names one.
	Hosts   []SweptHost
	Gateway string
}

// Build turns observations from many targets into a snapshot: it merges
// observations of the same device, derives links with Links, gives every
// device a stable ID, folds duplicate and per-member links, and picks a
// root.
func Build(obs []*Observations, opt BuildOptions) *Snapshot {
	merged, sources := Merge(obs)
	b := &builder{byName: map[string]string{}, byMAC: map[string]string{}, byAddr: map[string]string{}, devs: map[string]*Device{}}
	s := &Snapshot{Schema: Schema, Network: opt.Network, StartedAt: opt.StartedAt, Warnings: opt.Warnings}
	for _, o := range merged {
		if o.Seen.After(s.FinishedAt) {
			s.FinishedAt = o.Seen
		}
	}
	if s.FinishedAt.IsZero() {
		s.FinishedAt = time.Now().UTC()
	}
	if s.StartedAt.IsZero() {
		s.StartedAt = s.FinishedAt
	}

	ipOf := map[string]string{}
	ids := make([]string, len(merged))
	for i, o := range merged {
		ids[i] = b.managed(o, sources[i])
		for _, e := range o.ARP {
			if m := NormalizeMAC(e.MAC); m != "" && e.IP != "" {
				ipOf[m] = betterIP(ipOf[m], e.IP)
			}
		}
	}
	for _, o := range merged {
		for _, n := range o.Neighbors {
			b.neighbor(n, o)
		}
	}

	var links []Link
	for _, l := range Links(merged) {
		l.A.Device = b.resolve(l.A, ipOf)
		if l.Kind == LinkSegment {
			id := b.segment(l)
			l.B.Device = id
			for i := range l.Hosts {
				l.Hosts[i].Device = b.resolve(l.Hosts[i], ipOf)
			}
			b.devs[id].Hosts = len(l.Hosts)
		} else {
			l.B.Device = b.resolve(l.B, ipOf)
		}
		if l.A.Device == l.B.Device {
			if l.Kind != LinkSegment {
				s.SelfLinks = append(s.SelfLinks, l)
			}
			continue
		}
		links = append(links, l)
	}
	s.AddressConflicts = addressConflicts(merged, ids, b)
	links = foldLAGs(links, b)
	links = dedupe(links)
	links = b.addSwept(opt.Hosts, links, s.FinishedAt)

	for _, d := range b.devs {
		slices.Sort(d.MACs)
		d.MACs = slices.Compact(d.MACs)
		slices.SortFunc(d.Addresses, compareAddr)
		d.Addresses = slices.Compact(d.Addresses)
		s.Devices = append(s.Devices, *d)
	}
	slices.SortFunc(s.Devices, func(x, y Device) int { return cmp.Compare(x.ID, y.ID) })
	slices.SortFunc(links, func(x, y Link) int {
		return cmp.Or(cmp.Compare(x.A.Device, y.A.Device), compareInterfaces(x.A.Interface, y.A.Interface), cmp.Compare(x.B.Device, y.B.Device))
	})
	s.Links = links
	if s.Links == nil {
		s.Links = []Link{}
	}
	if s.Devices == nil {
		s.Devices = []Device{}
	}
	s.Root = pickRoot(s, merged, b, opt.Root, opt.Gateway)
	return s
}

type builder struct {
	byName, byMAC, byAddr map[string]string // to device ID
	devs                  map[string]*Device
}

func (b *builder) add(d *Device) *Device {
	id := d.ID
	for i := 2; b.devs[id] != nil; i++ {
		id = fmt.Sprintf("%s-%d", d.ID, i)
	}
	d.ID = id
	b.devs[id] = d
	if n := normName(d.Name); n != "" && d.Role != RoleSegment {
		if _, ok := b.byName[n]; !ok {
			b.byName[n] = id
		}
	}
	for _, m := range d.MACs {
		if _, ok := b.byMAC[m]; !ok {
			b.byMAC[m] = id
		}
	}
	for _, a := range d.Addresses {
		if _, ok := b.byAddr[a]; !ok {
			b.byAddr[a] = id
		}
	}
	return d
}

func (b *builder) managed(o *Observations, targets []string) string {
	d := &Device{
		ID:   slug(first(o.Device.Name, o.Source)),
		Name: first(o.Device.Name, o.Source), Role: o.Device.Role, Vendor: o.Device.Vendor, Model: o.Device.Model,
		OS: o.Device.OS, Version: o.Device.Version, Serial: o.Device.Serial,
		Targets: targets, Managed: true, Interfaces: o.Interfaces, VLANs: o.VLANs, LAGs: o.LAGs,
	}
	if len(targets) > 0 {
		d.ID = slug(targets[0])
	}
	if d.Role == "" {
		d.Role = RoleUnknown
	}
	for _, m := range append([]string{o.Device.ChassisMAC}, o.Device.MACs...) {
		if m = NormalizeMAC(m); m != "" {
			d.MACs = append(d.MACs, m)
		}
	}
	for _, i := range o.Interfaces {
		if m := NormalizeMAC(i.MAC); m != "" && m != "00:00:00:00:00:00" {
			d.MACs = append(d.MACs, m)
		}
	}
	for _, a := range o.Addresses {
		if p, err := netip.ParsePrefix(a.Address); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			d.Addresses = append(d.Addresses, p.Addr().String())
		}
	}
	b.add(d)
	for _, t := range targets {
		if n := normName(t); n != "" {
			b.byName[n] = d.ID
		}
	}
	return d.ID
}

// neighbor records a discovery neighbour that no target read as an
// unmanaged device, or adds what it says to the device already known.
func (b *builder) neighbor(n Neighbor, from *Observations) {
	mac := NormalizeMAC(n.MAC)
	id := b.lookup(n.Identity, mac, n.Address)
	if id != "" {
		d := b.devs[id]
		if !d.Managed {
			b.enrich(d, n, mac)
		}
		return
	}
	if n.Identity == "" && mac == "" && n.Address == "" {
		return
	}
	d := &Device{ID: slug(first(n.Identity, first(n.Address, mac))), Name: first(n.Identity, first(n.Address, mac)), Role: neighborRole(n)}
	b.enrich(d, n, mac)
	d.Evidence = append(d.Evidence, Evidence{Source: from.Source, Method: strings.Join(n.Methods, ","), Detail: "neighbour on " + n.LocalInterface, Seen: from.Seen})
	b.add(d)
}

func (b *builder) enrich(d *Device, n Neighbor, mac string) {
	d.Platform = first(d.Platform, n.Platform)
	d.Model = first(d.Model, n.Board)
	// RouterOS sends "7.16 (stable) <build time>"; the first word is the version.
	if f := strings.Fields(n.Version); len(f) > 0 {
		d.Version = first(d.Version, f[0])
	}
	if d.Vendor == "" && n.Platform != "" && !strings.ContainsAny(n.Platform, " /") {
		d.Vendor = n.Platform
	}
	if d.Role == RoleUnknown || d.Role == "" {
		d.Role = neighborRole(n)
	}
	if mac != "" && !slices.Contains(d.MACs, mac) {
		d.MACs = append(d.MACs, mac)
		if _, ok := b.byMAC[mac]; !ok {
			b.byMAC[mac] = d.ID
		}
	}
	for _, a := range []string{n.Address, n.Address6} {
		if _, err := netip.ParseAddr(a); err == nil && !slices.Contains(d.Addresses, a) {
			d.Addresses = append(d.Addresses, a)
			if _, ok := b.byAddr[a]; !ok {
				b.byAddr[a] = d.ID
			}
		}
	}
}

func neighborRole(n Neighbor) Role {
	caps := map[string]bool{}
	for _, c := range n.Capabilities {
		caps[strings.ToLower(c)] = true
	}
	switch {
	case caps["container"]:
		return RoleContainer
	case caps["wlan-ap"] || caps["wlan"]:
		return RoleAP
	case caps["bridge"] || caps["switch"]:
		return RoleSwitch
	case caps["router"]:
		return RoleRouter
	case caps["station"]:
		return RoleHost
	}
	return RoleUnknown
}

func (b *builder) lookup(name, mac, addr string) string {
	if n := normName(name); n != "" {
		if id, ok := b.byName[n]; ok {
			return id
		}
	}
	if mac != "" {
		if id, ok := b.byMAC[mac]; ok {
			return id
		}
	}
	if addr != "" {
		if id, ok := b.byAddr[addr]; ok {
			return id
		}
	}
	return ""
}

// resolve returns the device ID for a link endpoint, creating an
// unmanaged host for a MAC or address nav has not seen before.
func (b *builder) resolve(e Endpoint, ipOf map[string]string) string {
	mac := NormalizeMAC(e.MAC)
	addr := first(e.Address, ipOf[mac])
	if id := b.lookup(e.Device, mac, ""); id != "" {
		d := b.devs[id]
		if addr != "" && !d.Managed && !slices.Contains(d.Addresses, addr) {
			d.Addresses = append(d.Addresses, addr)
		}
		return id
	}
	if e.Device == "" && mac == "" {
		if id := b.lookup("", "", addr); id != "" {
			return id
		}
	}
	name := first(e.Device, first(addr, mac))
	d := &Device{ID: slug(name), Name: name, Role: RoleUnknown}
	if e.Device == "" && mac != "" {
		d.ID = "mac-" + strings.ReplaceAll(mac, ":", "")
	}
	if mac != "" {
		d.MACs = []string{mac}
	}
	if addr != "" {
		d.Addresses = []string{addr}
	}
	return b.add(d).ID
}

func (b *builder) segment(l Link) string {
	d := b.add(&Device{ID: "segment-" + slug(l.A.Device+"-"+l.A.Interface), Name: l.B.Device, Role: RoleSegment})
	return d.ID
}

// foldLAGs replaces links between the same two devices on members of one
// LAG with a single LAG link that lists the members.
func foldLAGs(links []Link, b *builder) []Link {
	lagOf := func(dev, port string) string {
		d := b.devs[dev]
		if d == nil {
			return ""
		}
		for _, i := range d.Interfaces {
			if slices.ContainsFunc(i.Members, func(m string) bool { return sameInterface(m, port) }) {
				return i.Name
			}
		}
		return ""
	}
	type key struct{ a, lag, b string }
	groups := map[key][]int{}
	var order []key
	for i, l := range links {
		if l.Kind == LinkSegment || l.Kind == LinkLogical {
			continue
		}
		lag := lagOf(l.A.Device, l.A.Interface)
		if lag == "" && l.Kind == LinkLAG {
			lag = l.A.Interface
		}
		if lag == "" {
			continue
		}
		k := key{l.A.Device, lag, l.B.Device}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	drop := map[int]bool{}
	var out []Link
	for _, k := range order {
		idx := groups[k]
		if len(idx) < 2 && links[idx[0]].Kind != LinkLAG {
			continue
		}
		l := links[idx[0]]
		l.Kind = LinkLAG
		var members []LinkMember
		var bLAG string
		for _, i := range idx {
			drop[i] = true
			m := links[i]
			if !sameInterface(m.A.Interface, k.lag) {
				members = append(members, LinkMember{A: m.A.Interface, B: m.B.Interface})
			}
			if x := lagOf(m.B.Device, m.B.Interface); x != "" {
				bLAG = x
			}
			if strongerConf(m.Confidence, l.Confidence) {
				l.Confidence = m.Confidence
			}
			if i != idx[0] {
				l.Evidence = append(l.Evidence, m.Evidence...)
			}
		}
		l.A.Interface = k.lag
		if bLAG != "" {
			l.B.Interface = bLAG
		} else if len(members) > 1 {
			var ports []string
			for _, m := range members {
				if m.B != "" {
					ports = append(ports, m.B)
				}
			}
			l.B.Interface = strings.Join(ports, ",")
		}
		slices.SortFunc(members, func(x, y LinkMember) int { return compareInterfaces(x.A, y.A) })
		l.Members = members
		out = append(out, l)
	}
	for i, l := range links {
		if !drop[i] {
			out = append(out, l)
		}
	}
	return out
}

// dedupe folds links between the same pair of devices: a logical link
// (heard on a VLAN interface) is dropped when a port-level link exists,
// several logical links become one, an inferred FDB link to a device that
// a discovery protocol already places is dropped, and the same port pair
// seen twice keeps the stronger link with both sets of evidence.
func dedupe(links []Link) []Link {
	pk := func(l Link) [2]string {
		a, b := l.A.Device, l.B.Device
		if a > b {
			a, b = b, a
		}
		return [2]string{a, b}
	}
	physical := map[[2]string]bool{}
	placed := map[string]bool{} // devices with a discovery-protocol link
	for _, l := range links {
		if l.Kind != LinkLogical {
			physical[pk(l)] = true
		}
		if l.Kind != LinkLogical && (l.Confidence == Confirmed || l.Confidence == Reported) {
			placed[l.A.Device], placed[l.B.Device] = true, true
		}
	}
	var out []Link
	seen := map[string]int{}
	for _, l := range links {
		k := pk(l)
		if l.Kind == LinkLogical && physical[k] {
			continue
		}
		if l.Confidence == Inferred && l.Kind != LinkSegment && placed[l.B.Device] && !l.B.Managed {
			continue
		}
		ends := []string{l.A.Device + "|" + normInterface(l.A.Interface), l.B.Device + "|" + normInterface(l.B.Interface)}
		slices.Sort(ends)
		key := ends[0] + "~" + ends[1]
		if l.Kind == LinkLogical {
			key = k[0] + "~" + k[1] + "~logical"
		}
		if i, ok := seen[key]; ok {
			if strongerConf(l.Confidence, out[i].Confidence) {
				l.Evidence = append(l.Evidence, out[i].Evidence...)
				out[i] = l
			} else {
				out[i].Evidence = append(out[i].Evidence, l.Evidence...)
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, l)
	}
	return out
}

// LinkMember is one member port pair of a LAG link.
type LinkMember struct {
	A string `json:"a" yaml:"a"`
	B string `json:"b,omitempty" yaml:"b,omitempty"`
}

var confRank = map[Confidence]int{Confirmed: 4, Reported: 3, Inferred: 2, Assumed: 1}

func strongerConf(a, b Confidence) bool { return confRank[a] > confRank[b] }

// pickRoot chooses the tree root: the asked-for device, else the device
// most default routes point at, else the managed device with most links.
func pickRoot(s *Snapshot, obs []*Observations, b *builder, want, gateway string) string {
	if want != "" {
		if d, ok := s.Find(want); ok {
			return d.ID
		}
		s.Warnings = append(s.Warnings, fmt.Sprintf("root %q is not on the map; using the default", want))
	}
	votes := map[string]int{}
	for _, o := range obs {
		for _, r := range o.Routes {
			if !r.Default() || !r.Active && r.Gateway == "" {
				continue
			}
			for _, gw := range append([]string{r.Gateway}, r.Gateways...) {
				if id := b.byAddr[gw]; id != "" {
					votes[id]++
				}
			}
		}
	}
	if len(votes) == 0 && gateway != "" {
		if id := b.byAddr[gateway]; id != "" {
			votes[id]++
		}
	}
	best, bestN := "", 0
	for id, n := range votes {
		if n > bestN || n == bestN && id < best {
			best, bestN = id, n
		}
	}
	if best != "" {
		// Default routes point at it, so it routes, whatever its
		// discovery capabilities said.
		for i := range s.Devices {
			if s.Devices[i].ID == best && !s.Devices[i].Managed {
				s.Devices[i].Role = RoleRouter
			}
		}
		return best
	}
	degree := map[string]int{}
	for _, l := range s.Links {
		degree[l.A.Device]++
		degree[l.B.Device]++
	}
	for _, d := range s.Devices {
		if d.Managed && (best == "" || degree[d.ID] > degree[best]) {
			best = d.ID
		}
	}
	return best
}

// slug turns a name into a stable ID: lower case letters, digits, dot,
// dash and underscore.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if out == "" {
		return "device"
	}
	return out
}

func compareAddr(a, b string) int {
	pa, ea := netip.ParseAddr(a)
	pb, eb := netip.ParseAddr(b)
	if ea != nil || eb != nil {
		return cmp.Compare(a, b)
	}
	return pa.Compare(pb)
}

// betterIP keeps the address that names a host best: IPv4 over IPv6, and
// a global IPv6 address over a link-local one.
func betterIP(cur, next string) string {
	if cur == "" {
		return next
	}
	c, err1 := netip.ParseAddr(cur)
	n, err2 := netip.ParseAddr(next)
	if err1 != nil || err2 != nil {
		return cur
	}
	rank := func(a netip.Addr) int {
		switch {
		case a.Is4():
			return 2
		case a.IsLinkLocalUnicast():
			return 0
		}
		return 1
	}
	if rank(n) > rank(c) {
		return next
	}
	return cur
}
