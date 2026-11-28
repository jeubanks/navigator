// Package render draws a topology snapshot as a text tree, a links table,
// CSV, Graphviz DOT or Mermaid. JSON and YAML go through pkg/output.
package render

import (
	"cmp"
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/topology"
)

// Options tune the text and Mermaid views.
type Options struct {
	// Hosts lists unmanaged end hosts one by one instead of counting them.
	// DOT, CSV and the links table always include them.
	Hosts bool
	// ASCII draws the tree and link marks with ASCII only, for pipes and
	// terminals without Unicode.
	ASCII bool
}

// mark returns the link symbol for the tree view.
func mark(l topology.Link, ascii bool) string {
	type pair struct{ u, a string }
	var p pair
	switch {
	case l.Confidence == topology.Assumed:
		p = pair{"??", "??"}
	case l.Kind == topology.LinkLAG:
		p = pair{"══", "=="}
	case l.Confidence == topology.Inferred:
		p = pair{"··", ".."}
	case l.Kind == topology.LinkLogical:
		p = pair{"~~", "~~"}
	default:
		p = pair{"──", "--"}
	}
	if ascii {
		return p.a
	}
	return p.u
}

// methods lists the distinct evidence methods of a link.
func methods(l topology.Link) string {
	var ms []string
	for _, e := range l.Evidence {
		for _, m := range strings.Split(e.Method, ",") {
			if m != "" && !slices.Contains(ms, m) {
				ms = append(ms, m)
			}
		}
	}
	slices.Sort(ms)
	return strings.Join(ms, ",")
}

// deviceLabel is "name (model, OS version)  address".
func deviceLabel(d topology.Device) string {
	if d.Role == topology.RoleSegment {
		return "unmanaged segment (" + plural(d.Hosts, "host") + ")"
	}
	var b strings.Builder
	b.WriteString(d.Label())
	var info []string
	if d.Model != "" {
		info = append(info, d.Model)
	} else if d.Platform != "" {
		info = append(info, d.Platform)
	}
	if v := strings.TrimSpace(d.OS + " " + d.Version); v != "" {
		info = append(info, v)
	}
	if len(info) > 0 {
		b.WriteString(" (" + strings.Join(info, ", ") + ")")
	}
	if len(d.Addresses) > 0 && d.Addresses[0] != d.Label() {
		b.WriteString("  " + d.Addresses[0])
	}
	return b.String()
}

// adjacency maps each device to the links that touch it.
type edge struct {
	link   topology.Link
	near   topology.Endpoint // this device's end
	far    topology.Endpoint
	strong int
}

func adjacency(s *topology.Snapshot) map[string][]edge {
	rank := map[topology.Confidence]int{topology.Confirmed: 0, topology.Reported: 1, topology.Inferred: 2, topology.Assumed: 3}
	adj := map[string][]edge{}
	for _, l := range s.Links {
		r := rank[l.Confidence]
		if l.Kind == topology.LinkLogical {
			r += 4
		}
		adj[l.A.Device] = append(adj[l.A.Device], edge{l, l.A, l.B, r})
		adj[l.B.Device] = append(adj[l.B.Device], edge{l, l.B, l.A, r})
	}
	return adj
}

// tree is a spanning tree of the map: each device's parent edge, found
// breadth first from the root, preferring stronger links.
type tree struct {
	children map[string][]edge
	order    []string // roots of the components, first the snapshot root
}

func spanning(s *topology.Snapshot) tree {
	adj := adjacency(s)
	t := tree{children: map[string][]edge{}}
	seen := map[string]bool{}
	devs := map[string]topology.Device{}
	for _, d := range s.Devices {
		devs[d.ID] = d
	}
	var starts []string
	if s.Root != "" {
		starts = append(starts, s.Root)
	}
	// Then other components, managed and infrastructure devices first.
	rest := slices.Clone(s.Devices)
	slices.SortStableFunc(rest, func(x, y topology.Device) int {
		return cmp.Or(boolRank(!x.Managed, !y.Managed), boolRank(!x.Infra(), !y.Infra()), boolRank(x.Leaf(), y.Leaf()), cmp.Compare(x.ID, y.ID))
	})
	for _, d := range rest {
		starts = append(starts, d.ID)
	}
	for _, root := range starts {
		if seen[root] {
			continue
		}
		seen[root] = true
		t.order = append(t.order, root)
		queue := []string{root}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			es := slices.Clone(adj[cur])
			slices.SortStableFunc(es, func(x, y edge) int {
				return cmp.Or(cmp.Compare(x.strong, y.strong), compareNat(x.near.Interface, y.near.Interface), cmp.Compare(x.far.Device, y.far.Device))
			})
			for _, e := range es {
				if seen[e.far.Device] {
					continue
				}
				seen[e.far.Device] = true
				t.children[cur] = append(t.children[cur], e)
				queue = append(queue, e.far.Device)
			}
		}
	}
	for id := range t.children {
		cs := t.children[id]
		slices.SortStableFunc(cs, func(x, y edge) int {
			dx, dy := devs[x.far.Device], devs[y.far.Device]
			return cmp.Or(boolRank(dx.Leaf(), dy.Leaf()), compareNat(x.near.Interface, y.near.Interface), cmp.Compare(dx.Label(), dy.Label()))
		})
	}
	return t
}

func boolRank(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// Text draws the map as a tree from the root.
func Text(w io.Writer, s *topology.Snapshot, opt Options) error {
	devs := map[string]topology.Device{}
	for _, d := range s.Devices {
		devs[d.ID] = d
	}
	t := spanning(s)
	type line struct{ left, right string }
	var lines []line
	branch, last, pipe, space := "├─ ", "└─ ", "│  ", "   "
	if opt.ASCII {
		branch, last, pipe = "|- ", "`- ", "|  "
	}
	port := func(p string) string {
		if p == "" {
			return ""
		}
		return "[" + p + "] "
	}
	var walk func(id, prefix string)
	walk = func(id, prefix string) {
		cs := t.children[id]
		var shown []edge
		hidden := 0
		hiddenPorts := map[string]bool{}
		for _, e := range cs {
			if !opt.Hosts && devs[e.far.Device].Leaf() && len(t.children[e.far.Device]) == 0 {
				hidden++
				hiddenPorts[e.near.Interface] = true
				continue
			}
			shown = append(shown, e)
		}
		for i, e := range shown {
			conn, next := branch, pipe
			if i == len(shown)-1 && hidden == 0 {
				conn, next = last, space
			}
			d := devs[e.far.Device]
			left := prefix + conn + port(e.near.Interface) + mark(e.link, opt.ASCII) + " " + port(e.far.Interface) + deviceLabel(d)
			lines = append(lines, line{left, fmt.Sprintf("%-9s %s", e.link.Confidence, methods(e.link))})
			if d.Role == topology.RoleSegment && opt.Hosts {
				for j, h := range e.link.Hosts {
					c := branch
					if j == len(e.link.Hosts)-1 {
						c = last
					}
					hd := devs[h.Device]
					lines = append(lines, line{prefix + next + c + deviceLabel(hd), ""})
				}
			}
			walk(e.far.Device, prefix+next)
		}
		if hidden > 0 {
			delete(hiddenPorts, "")
			where := "behind it"
			if len(hiddenPorts) > 0 {
				where = "on " + plural(len(hiddenPorts), "port")
			}
			lines = append(lines, line{fmt.Sprintf("%s%s… %s %s (--hosts lists them)", prefix, last, plural(hidden, "host"), where), ""})
			if opt.ASCII {
				lines[len(lines)-1].left = strings.Replace(lines[len(lines)-1].left, "…", "...", 1)
			}
		}
	}
	c := s.Counts()
	if _, err := fmt.Fprintf(w, "%s: %d devices, %d links (%d confirmed, %d reported, %d inferred, %d assumed)\n\n",
		cmp.Or(s.Network, "network"), len(s.Devices), len(s.Links),
		c[topology.Confirmed], c[topology.Reported], c[topology.Inferred], c[topology.Assumed]); err != nil {
		return err
	}
	inSegment := map[string]bool{}
	for _, l := range s.Links {
		for _, h := range l.Hosts {
			inSegment[h.Device] = true
		}
	}
	for i, root := range t.order {
		d := devs[root]
		if inSegment[root] && len(t.children[root]) == 0 || !opt.Hosts && d.Leaf() && len(t.children[root]) == 0 {
			continue // listed under its segment, or a lone host; both are in JSON
		}
		if i > 0 {
			lines = append(lines, line{"", ""})
		}
		lines = append(lines, line{deviceLabel(d), ""})
		walk(root, "")
	}
	width := 0
	for _, l := range lines {
		width = max(width, runeLen(l.left))
	}
	for _, l := range lines {
		if l.right == "" {
			if _, err := fmt.Fprintln(w, l.left); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "%s%s  %s\n", l.left, strings.Repeat(" ", width-runeLen(l.left)), strings.TrimRight(l.right, " ")); err != nil {
			return err
		}
	}
	legend := "\n── link  ══ LAG  ·· inferred (FDB)  ~~ heard on a VLAN interface  ?? assumed (ARP only)\n"
	if opt.ASCII {
		legend = "\n-- link  == LAG  .. inferred (FDB)  ~~ heard on a VLAN interface  ?? assumed (ARP only)\n"
	}
	if _, err := io.WriteString(w, legend); err != nil {
		return err
	}
	for _, warn := range s.Warnings {
		if _, err := fmt.Fprintf(w, "warning: %s\n", warn); err != nil {
			return err
		}
	}
	return nil
}

func runeLen(s string) int { return len([]rune(s)) }

// LinkHeaders are the columns of LinkRows.
var LinkHeaders = []string{"device", "port", "peer", "peer port", "kind", "confidence", "vlans", "evidence"}

// LinkRows returns one row per link for a table.
func LinkRows(s *topology.Snapshot) [][]string {
	devs := map[string]topology.Device{}
	for _, d := range s.Devices {
		devs[d.ID] = d
	}
	rows := make([][]string, 0, len(s.Links))
	for _, l := range s.Links {
		rows = append(rows, []string{
			devs[l.A.Device].Label(), dash(l.A.Interface), peerName(devs[l.B.Device]), dash(l.B.Interface),
			string(l.Kind), string(l.Confidence), dash(vlans(l.VLANs)), methods(l),
		})
	}
	return rows
}

func peerName(d topology.Device) string {
	if d.Role == topology.RoleSegment {
		return fmt.Sprintf("segment (%d hosts)", d.Hosts)
	}
	if d.Name == "" && len(d.Addresses) > 0 {
		return d.Addresses[0]
	}
	return d.Label()
}

// CSV writes one row per link, plus one row per host inside a segment.
// Unknown fields are empty.
func CSV(w io.Writer, s *topology.Snapshot) error {
	devs := map[string]topology.Device{}
	for _, d := range s.Devices {
		devs[d.ID] = d
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"device", "port", "peer", "peer_port", "peer_role", "peer_mac", "peer_address", "kind", "confidence", "vlans", "evidence", "segment"})
	for _, l := range s.Links {
		a, b := devs[l.A.Device], devs[l.B.Device]
		row := func(peer topology.Device, ep topology.Endpoint, segment string) []string {
			mac, addr := ep.MAC, ep.Address
			if mac == "" && len(peer.MACs) > 0 {
				mac = peer.MACs[0]
			}
			if addr == "" && len(peer.Addresses) > 0 {
				addr = peer.Addresses[0]
			}
			return []string{a.Label(), l.A.Interface, peer.Label(), ep.Interface, string(peer.Role), mac, addr,
				string(l.Kind), string(l.Confidence), vlans(l.VLANs), methods(l), segment}
		}
		if b.Role == topology.RoleSegment {
			for _, h := range l.Hosts {
				_ = cw.Write(row(devs[h.Device], h, b.ID))
			}
			continue
		}
		_ = cw.Write(row(b, l.B, ""))
	}
	cw.Flush()
	return cw.Error()
}

func vlans(vs []int) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// compareNat orders interface names naturally (ether2 before ether10).
func compareNat(a, b string) int {
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da != "" && db != "" {
			ta, tb := strings.TrimLeft(da, "0"), strings.TrimLeft(db, "0")
			if c := cmp.Or(cmp.Compare(len(ta), len(tb)), cmp.Compare(ta, tb)); c != 0 {
				return c
			}
			a, b = a[len(da):], b[len(db):]
			continue
		}
		if a[0] != b[0] {
			return cmp.Compare(a[0], b[0])
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

func digits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
