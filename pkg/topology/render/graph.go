package render

import (
	"fmt"
	"io"
	"strings"

	"github.com/jeubanks/navigator/pkg/topology"
)

// DOT writes the map as a Graphviz graph. Every device and link is
// included; render it with `dot -Tsvg`.
func DOT(w io.Writer, s *topology.Snapshot) error {
	var b strings.Builder
	name := s.Network
	if name == "" {
		name = "network"
	}
	fmt.Fprintf(&b, "graph %s {\n", dotQuote(name))
	b.WriteString("  graph [rankdir=LR, overlap=false, splines=true];\n")
	b.WriteString("  node  [shape=box, style=rounded, fontname=\"Helvetica\", fontsize=10];\n")
	b.WriteString("  edge  [fontname=\"Helvetica\", fontsize=8];\n")
	for _, d := range s.Devices {
		attrs := []string{"label=" + dotQuote(dotLabel(d)), "shape=" + dotShape(d.Role)}
		style := "rounded"
		switch {
		case d.Role == topology.RoleSegment:
			style = "dashed"
		case d.Managed:
			style = "rounded,bold"
		}
		if d.Role == topology.RoleHost || d.Role == topology.RoleUnknown || d.Role == topology.RoleSegment {
			style = strings.TrimPrefix(strings.TrimPrefix(style, "rounded,"), "rounded")
		}
		if style != "" {
			attrs = append(attrs, "style="+dotQuote(style))
		}
		if d.ID == s.Root {
			attrs = append(attrs, "peripheries=2")
		}
		fmt.Fprintf(&b, "  %s [%s];\n", dotQuote(d.ID), strings.Join(attrs, ", "))
	}
	for _, l := range s.Links {
		var attrs []string
		if l.A.Interface != "" {
			attrs = append(attrs, "taillabel="+dotQuote(l.A.Interface))
		}
		if l.B.Interface != "" {
			attrs = append(attrs, "headlabel="+dotQuote(l.B.Interface))
		}
		switch l.Confidence {
		case topology.Reported:
			attrs = append(attrs, "color=gray40")
		case topology.Inferred:
			attrs = append(attrs, "style=dotted")
		case topology.Assumed:
			attrs = append(attrs, "style=dashed", `label="?"`)
		}
		if l.Kind == topology.LinkLogical && l.Confidence != topology.Assumed {
			attrs = append(attrs, "style=dashed", "color=gray60")
		}
		if l.Kind == topology.LinkLAG {
			attrs = append(attrs, "penwidth=3")
		}
		if len(l.VLANs) > 0 && l.Confidence != topology.Assumed {
			attrs = append(attrs, "label="+dotQuote("vlan "+vlans(l.VLANs)))
		}
		fmt.Fprintf(&b, "  %s -- %s", dotQuote(l.A.Device), dotQuote(l.B.Device))
		if len(attrs) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(attrs, ", "))
		}
		b.WriteString(";\n")
		// Hosts inside a segment hang off the segment node.
		for _, h := range l.Hosts {
			fmt.Fprintf(&b, "  %s -- %s [style=dotted];\n", dotQuote(l.B.Device), dotQuote(h.Device))
		}
	}
	b.WriteString("}\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func dotLabel(d topology.Device) string {
	lines := []string{d.Label()}
	if d.Role == topology.RoleSegment {
		lines = []string{"unmanaged segment", fmt.Sprintf("%d hosts", d.Hosts)}
	}
	var info []string
	if d.Model != "" {
		info = append(info, d.Model)
	} else if d.Platform != "" {
		info = append(info, d.Platform)
	}
	if len(d.Addresses) > 0 && d.Addresses[0] != d.Label() {
		info = append(info, d.Addresses[0])
	}
	if len(info) > 0 {
		lines = append(lines, strings.Join(info, " · "))
	}
	return strings.Join(lines, "\n")
}

func dotShape(r topology.Role) string {
	switch r {
	case topology.RoleRouter:
		return "box3d"
	case topology.RoleSwitch:
		return "box"
	case topology.RoleAP:
		return "house"
	case topology.RoleK8sNode:
		return "component"
	case topology.RoleSegment:
		return "folder"
	}
	return "ellipse"
}

// dotQuote quotes s as a DOT string; \n stays a DOT line break.
func dotQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

// Mermaid writes the map as a Mermaid flowchart, which GitHub, GitLab and
// most Markdown viewers render. Unmanaged end hosts are counted per device
// unless opt.Hosts is set.
func Mermaid(w io.Writer, s *topology.Snapshot, opt Options) error {
	devs := map[string]topology.Device{}
	for _, d := range s.Devices {
		devs[d.ID] = d
	}
	ids := map[string]string{}
	used := map[string]bool{}
	nodeID := func(id string) string {
		if v, ok := ids[id]; ok {
			return v
		}
		var b strings.Builder
		b.WriteString("n_")
		for _, r := range id {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		v := b.String()
		for i := 2; used[v]; i++ {
			v = fmt.Sprintf("%s_%d", b.String(), i)
		}
		used[v] = true
		ids[id] = v
		return v
	}
	hidden := func(id string) bool { return !opt.Hosts && devs[id].Leaf() }
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, d := range s.Devices {
		if hidden(d.ID) {
			continue
		}
		fmt.Fprintf(&b, "  %s%s\n", nodeID(d.ID), mermaidShape(d.Role, mermaidLabel(d)))
	}
	counts := map[string]int{}
	var countOrder []string
	for _, l := range s.Links {
		if hidden(l.B.Device) || hidden(l.A.Device) {
			keep := l.A.Device
			if hidden(l.A.Device) {
				keep = l.B.Device
			}
			if counts[keep] == 0 {
				countOrder = append(countOrder, keep)
			}
			counts[keep]++
			continue
		}
		arrow := "---"
		switch {
		case l.Kind == topology.LinkLAG:
			arrow = "==="
		case l.Confidence == topology.Inferred || l.Confidence == topology.Assumed || l.Kind == topology.LinkLogical:
			arrow = "-.-"
		}
		label := mermaidPorts(l)
		if l.Confidence == topology.Assumed {
			label = strings.TrimSpace(label + " ?")
		}
		if label != "" {
			fmt.Fprintf(&b, "  %s %s|%s| %s\n", nodeID(l.A.Device), arrow, mermaidQuote(label), nodeID(l.B.Device))
		} else {
			fmt.Fprintf(&b, "  %s %s %s\n", nodeID(l.A.Device), arrow, nodeID(l.B.Device))
		}
		if opt.Hosts {
			for _, h := range l.Hosts {
				fmt.Fprintf(&b, "  %s -.- %s\n", nodeID(l.B.Device), nodeID(h.Device))
			}
		}
	}
	for _, id := range countOrder {
		hn := nodeID(id) + "_hosts"
		fmt.Fprintf(&b, "  %s([%s])\n", hn, mermaidQuote(plural(counts[id], "host")))
		fmt.Fprintf(&b, "  %s -.- %s\n", nodeID(id), hn)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mermaidPorts(l topology.Link) string {
	switch {
	case l.A.Interface != "" && l.B.Interface != "":
		return l.A.Interface + " ⇄ " + l.B.Interface
	case l.A.Interface != "":
		return l.A.Interface
	}
	return l.B.Interface
}

func mermaidLabel(d topology.Device) string {
	if d.Role == topology.RoleSegment {
		return fmt.Sprintf("unmanaged segment<br/>%d hosts", d.Hosts)
	}
	l := mermaidEscape(d.Label())
	if d.Model != "" {
		l += "<br/>" + mermaidEscape(d.Model)
	} else if d.Platform != "" {
		l += "<br/>" + mermaidEscape(d.Platform)
	}
	return l
}

func mermaidShape(r topology.Role, label string) string {
	q := `"` + label + `"`
	switch r {
	case topology.RoleRouter:
		return "[[" + q + "]]"
	case topology.RoleSwitch:
		return "[" + q + "]"
	case topology.RoleAP:
		return "{{" + q + "}}"
	case topology.RoleSegment:
		return "[(" + q + ")]"
	}
	return "([" + q + "])"
}

func mermaidQuote(s string) string { return `"` + mermaidEscape(s) + `"` }

// mermaidEscape replaces characters that end a quoted Mermaid label.
func mermaidEscape(s string) string {
	return strings.NewReplacer(`"`, "#quot;", "<", "#lt;", ">", "#gt;", "|", "#124;").Replace(s)
}
