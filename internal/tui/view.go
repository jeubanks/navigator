package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"gopkg.in/yaml.v3"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/topology/render"
)

const (
	headerLines = 2 // tabs, rule
	footerLines = 3 // status, cli hint, keys
	minWidth    = 40
	minHeight   = 10
)

func (m Model) bodyHeight() int { return max(1, m.height-headerLines-footerLines) }

// listWidth is the width of the target list beside the detail pane.
func (m Model) listWidth() int {
	w := 12
	for _, t := range m.cfg.Targets {
		w = max(w, lipgloss.Width(t.Name)+10)
	}
	return min(w, max(20, m.width/3))
}

func (m Model) checkTableHeight() int { return max(1, m.bodyHeight()-6) }

// layout sizes the detail viewport for the current tab.
func (m *Model) layout() {
	w, h := max(m.width, minWidth), m.bodyHeight()
	switch m.tab {
	case tabMap:
		m.detail.Width, m.detail.Height = w, h-2
	case tabDrift:
		m.detail.Width, m.detail.Height = w, max(1, h-m.driftListHeight())
	default:
		m.detail.Width, m.detail.Height = max(10, w-m.listWidth()-3), h
	}
	m.refresh()
}

// refresh rebuilds the detail pane for the current tab and selection.
func (m *Model) refresh() {
	if m.listTop > m.cursor {
		m.listTop = m.cursor
	}
	if h := m.bodyHeight(); m.cursor >= m.listTop+h {
		m.listTop = m.cursor - h + 1
	}
	var content string
	switch m.tab {
	case tabInventory:
		content = m.inventoryDetail()
	case tabFacts:
		content = m.factsDetail()
	case tabMap:
		content = m.mapContent()
	case tabDrift:
		content = m.driftContent()
	default:
		return
	}
	m.detail.SetContent(content)
}

// View implements tea.Model.
func (m Model) View() string {
	if m.width == 0 {
		return "loading…"
	}
	if m.width < minWidth || m.height < minHeight {
		return fmt.Sprintf("Navigator needs at least %dx%d (now %dx%d).", minWidth, minHeight, m.width, m.height)
	}
	var b strings.Builder
	b.WriteString(m.header())
	b.WriteString("\n")
	var body string
	switch {
	case m.help:
		body = m.helpView()
	case m.prompt != nil:
		body = m.promptView()
	case m.tab == tabChecks:
		body = m.checksView()
	case m.tab == tabMap:
		body = m.mapPane()
	case m.tab == tabDrift:
		body = m.driftPane()
	default:
		body = m.splitView()
	}
	b.WriteString(fit(body, m.width, m.bodyHeight()))
	b.WriteString("\n")
	b.WriteString(m.footer())
	return b.String()
}

func (m Model) header() string {
	var tabs []string
	for i, n := range tabNames {
		label := fmt.Sprintf("%d %s", i+1, n)
		if tab(i) == m.tab {
			tabs = append(tabs, styleTabOn.Render(label))
		} else {
			tabs = append(tabs, styleTab.Render(label))
		}
	}
	left := styleTitle.Render("nav") + " " + strings.Join(tabs, "")
	src := m.cfg.InventoryPath
	if src == "" {
		src = "no inventory (this machine)"
	}
	right := styleDim.Render(fmt.Sprintf("%s · %d targets", src, len(m.cfg.Targets)))
	if m.cfg.Scope != "" && m.cfg.Scope != "default" {
		right = styleHead.Render("project "+m.cfg.Scope) + styleDim.Render(" · ") + right
	}
	gap := m.width - lipgloss.Width(left) - lipgloss.Width(right)
	line := left
	if gap > 0 {
		line += strings.Repeat(" ", gap) + right
	}
	return ansi.Truncate(line, m.width, "…") + "\n" + styleDim.Render(strings.Repeat("─", m.width))
}

func (m Model) footer() string {
	status := m.status
	if m.running != "" {
		status = m.spin.View() + " " + m.running + "…  (esc cancels)"
	}
	if m.filtering {
		status = m.filter.View()
	} else if m.factFiltering {
		status = m.factFilter.View()
	} else if q := m.filter.Value(); q != "" && status == "" {
		status = fmt.Sprintf("filter: %s (%d of %d)  esc clears", q, len(m.visible), len(m.cfg.Targets))
	}
	hint := styleDim.Render("cli: ") + m.cliHint()
	return strings.Join([]string{
		ansi.Truncate(status, m.width, "…"),
		ansi.Truncate(hint, m.width, "…"),
		ansi.Truncate(styleDim.Render(m.keyHelp()), m.width, "…"),
	}, "\n")
}

func (m Model) keyHelp() string {
	common := "1-5/tab views · c/C collect · r/R check · w setup · ? help · q quit"
	switch m.tab {
	case tabChecks:
		return "j/k move · s status · t this target · " + common
	case tabMap:
		return "v tree/links/findings · n network · H hosts · u reload · ←↑↓→ scroll · " + common
	case tabDrift:
		return "j/k baseline · enter vs saved · d vs live · u reload · pgup/pgdn scroll · " + common
	case tabFacts:
		return "j/k move · / targets · f facts filter · enter/→ scroll · " + common
	default:
		return "j/k move · / filter · enter/→ detail · " + common
	}
}

// cliHint is the nav command that shows the same thing, so the TUI also
// teaches the CLI.
func (m Model) cliHint() string {
	args := []string{"nav"}
	sel := func() {
		if t, ok := m.selected(); ok {
			args = append(args, "-t", t.Name)
		}
	}
	switch m.tab {
	case tabInventory:
		args = append(args, "inventory", "list")
		sel()
	case tabFacts:
		args = append(args, "collect")
		sel()
	case tabChecks:
		args = append(args, "check")
		if m.checkScope {
			sel()
		}
	case tabMap:
		args = append(args, "map")
		switch m.mapView {
		case mapLinks:
			args = append(args, "links")
		case mapFindings:
			args = append(args, "check")
		}
		if n := m.cfg.Networks[m.network]; n != "default" {
			args = append(args, "--network", n)
		}
		if m.hosts && m.mapView == mapTree {
			args = append(args, "--hosts")
		}
	case tabDrift:
		if len(m.baselines) == 0 {
			args = append(args, "baseline", "list")
			break
		}
		args = append(args, "diff", m.baselines[m.baseCursor].Name)
		if m.report != nil && m.reportTo == "latest" {
			args = append(args, "latest")
		}
	}
	if m.cfg.InventoryFlag != "" {
		args = append(args, "-i", m.cfg.InventoryFlag)
	}
	return strings.Join(args, " ")
}

// splitView is the target list with the detail pane beside it.
func (m Model) splitView() string {
	lw, h := m.listWidth(), m.bodyHeight()
	var rows []string
	if len(m.visible) == 0 {
		if len(m.cfg.Targets) == 0 {
			rows = append(rows, styleDim.Render("no targets"))
		} else {
			rows = append(rows, styleDim.Render("no target matches"))
		}
	}
	for i := m.listTop; i < len(m.visible) && i < m.listTop+h; i++ {
		t := m.cfg.Targets[m.visible[i]]
		mark := " "
		if w := m.worst(t.Name); w != "" {
			mark = statusStyles[w].Render("●")
		} else if _, ok := m.collected[t.Name]; ok {
			mark = styleDim.Render("○")
		}
		name := ansi.Truncate(t.Name, lw-9, "…")
		line := fmt.Sprintf("%-*s %s", lw-9, name, styleDim.Render(fmt.Sprintf("%-6s", t.Kind)))
		switch {
		case i == m.cursor && m.focus == paneList:
			line = styleCursor.Render(padRight(fmt.Sprintf("%-*s %-6s", lw-9, name, t.Kind), lw-2))
		case i == m.cursor:
			line = styleCursorLo.Render(fmt.Sprintf("%-*s", lw-9, name)) + " " + styleDim.Render(fmt.Sprintf("%-6s", t.Kind))
		}
		rows = append(rows, mark+" "+line)
	}
	list := fit(strings.Join(rows, "\n"), lw, h)
	sep := make([]string, h)
	for i := range sep {
		sep[i] = styleDim.Render(" │ ")
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, list, strings.Join(sep, "\n"), m.detail.View())
}

// kv lays out label/value pairs.
func kv(b *strings.Builder, pairs [][2]string) {
	w := 0
	for _, p := range pairs {
		w = max(w, len(p[0]))
	}
	for _, p := range pairs {
		fmt.Fprintf(b, "  %s  %s\n", styleDim.Render(fmt.Sprintf("%-*s", w, p[0])), p[1])
	}
}

func (m Model) inventoryDetail() string {
	t, ok := m.selected()
	if !ok {
		return styleDim.Render("Nothing selected. / filters the list; esc clears the filter.")
	}
	var b strings.Builder
	b.WriteString(styleHead.Render(t.Name) + "\n\n")
	port := ""
	if t.Port != 0 {
		port = fmt.Sprint(t.Port)
	}
	from := func(field, v string) string {
		if v == "" || v == "-" {
			return dash(v)
		}
		if o := t.Origins[field]; o != "" && o != inventory.OriginTarget {
			return v + "  " + styleDim.Render("← "+o)
		}
		return v
	}
	timeout := ""
	if t.Timeout != 0 {
		timeout = t.Timeout.String()
	}
	kv(&b, [][2]string{
		{"kind", string(t.Kind)},
		{"platform", dash(t.Platform)},
		{"address", dash(t.Address)},
		{"port", from("port", port)},
		{"transport", from("transport", t.Transport)},
		{"user", from("user", t.User)},
		{"credentials", from("credentials", t.Credentials)},
		{"become", from("become_credentials", t.BecomeCredentials)},
		{"timeout", from("timeout", timeout)},
		{"access", dash(strings.Join(t.Access, ", "))},
		{"groups", dash(strings.Join(t.Groups, ", "))},
		{"labels", dash(labels(t.Labels))},
	})
	if t.Kubeconfig != "" || t.Context != "" {
		kv(&b, [][2]string{{"kubeconfig", from("kubeconfig", t.Kubeconfig)}, {"context", from("context", t.Context)}})
	}
	if len(t.Vars) > 0 {
		b.WriteString("\n" + styleHead.Render("vars") + "\n")
		keys := make([]string, 0, len(t.Vars))
		for k := range t.Vars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			y, err := yaml.Marshal(map[string]any{k: t.Vars[k]})
			if err != nil {
				continue
			}
			b.WriteString("  " + from("vars."+k, strings.TrimSpace(string(y))) + "\n")
		}
	}
	b.WriteString("\n" + styleHead.Render("modules") + "\n")
	if mods := m.cfg.Backend.Modules(t); len(mods) > 0 {
		for _, mod := range mods {
			b.WriteString("  " + mod + "\n")
		}
	} else {
		b.WriteString(styleDim.Render("  none handles this target") + "\n")
	}
	b.WriteString("\n" + styleHead.Render("status") + "\n")
	if at, ok := m.collected[t.Name]; ok {
		b.WriteString("  facts collected " + at.Format("15:04:05") + " (2 Facts)\n")
	} else {
		b.WriteString(styleDim.Render("  facts not collected yet: c collects") + "\n")
	}
	counts := map[module.Status]int{}
	for _, c := range m.checks {
		if c.Target == t.Name || c.source == t.Name {
			counts[c.Status]++
		}
	}
	if len(counts) > 0 {
		var parts []string
		for _, s := range []module.Status{module.StatusError, module.StatusFail, module.StatusWarn, module.StatusPass, module.StatusSkip} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], statusText(s)))
			}
		}
		b.WriteString("  checks " + strings.Join(parts, ", ") + " (3 Checks)\n")
	} else {
		b.WriteString(styleDim.Render("  not checked yet: r runs its checks") + "\n")
	}
	if m.snap != nil {
		if d, ok := m.snap.Find(t.Name); ok {
			fmt.Fprintf(&b, "  on the %s map as %s (%s)\n", m.snap.Network, d.Label(), d.Role)
		}
	}
	return b.String()
}

func labels(l map[string]string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = k + "=" + l[k]
	}
	return strings.Join(keys, ", ")
}

func (m Model) factsDetail() string {
	t, ok := m.selected()
	if !ok {
		return styleDim.Render("Nothing selected.")
	}
	res, ok := m.facts[t.Name]
	if !ok {
		return styleHead.Render(t.Name) + "\n\n" + styleDim.Render("No facts yet. c collects this target, C every target in the list.")
	}
	var b strings.Builder
	b.WriteString(styleHead.Render(t.Name))
	if at, ok := m.collected[t.Name]; ok {
		b.WriteString(styleDim.Render("  collected " + at.Format("2006-01-02 15:04:05")))
	}
	if q := m.factFilter.Value(); q != "" {
		b.WriteString(styleDim.Render("  facts filter: " + q + " (esc clears)"))
	}
	b.WriteString("\n")
	if len(res) == 0 {
		b.WriteString("\n" + styleDim.Render("No module collected anything from this target.") + "\n")
	}
	for _, r := range res {
		head := r.Module
		if head == "" {
			head = "-"
		}
		b.WriteString("\n" + styleHead.Render(head) + styleDim.Render(fmt.Sprintf("  %s", r.Duration.Round(1e6))) + "\n")
		if r.Error != "" {
			b.WriteString("  " + statusText(module.StatusError) + " " + r.Error + "\n")
			continue
		}
		if r.Facts == nil {
			continue
		}
		rows := output.FlattenFacts(r.Facts.Data)
		if q := strings.ToLower(m.factFilter.Value()); q != "" {
			keep := rows[:0]
			for _, p := range rows {
				if strings.Contains(strings.ToLower(p[0]), q) || strings.Contains(strings.ToLower(p[1]), q) {
					keep = append(keep, p)
				}
			}
			rows = keep
			if len(rows) == 0 {
				b.WriteString(styleDim.Render("  nothing matches "+q) + "\n")
			}
		}
		kv(&b, rows)
	}
	return b.String()
}

func (m Model) checksView() string {
	rows := m.checkRows()
	var b strings.Builder
	counts := map[module.Status]int{}
	for _, c := range m.checks {
		counts[c.Status]++
	}
	var sum []string
	for _, s := range []module.Status{module.StatusError, module.StatusFail, module.StatusWarn, module.StatusPass, module.StatusSkip} {
		if counts[s] > 0 {
			sum = append(sum, fmt.Sprintf("%d %s", counts[s], statusText(s)))
		}
	}
	scope := "all targets"
	if t, ok := m.selected(); m.checkScope && ok {
		scope = t.Name
	}
	fmt.Fprintf(&b, "%s  %s  %s\n", styleHead.Render("Checks"),
		styleDim.Render(fmt.Sprintf("showing %s, %s", statusFilterNames[m.statusShow], scope)), strings.Join(sum, " · "))
	if len(m.checks) == 0 {
		b.WriteString("\n" + styleDim.Render("No checks run yet. r checks the selected target, R every target in the list,\n"+
			"with the topology checks of the latest saved map.") + "\n")
		return b.String()
	}
	if len(rows) == 0 {
		b.WriteString("\n" + styleDim.Render("No check matches this filter (s changes it).") + "\n")
		return b.String()
	}
	th := m.checkTableHeight()
	top := m.checkTop
	if m.checkCursor < top {
		top = m.checkCursor
	}
	if m.checkCursor >= top+th {
		top = m.checkCursor - th + 1
	}
	body := make([][]string, len(rows))
	for i, c := range rows {
		body[i] = []string{c.Target, c.Module, c.ID, string(c.Status), c.Message}
	}
	lines := table([]string{"target", "module", "check", "status", "message"}, body, m.width)
	b.WriteString(styleHead.Render(lines[0]) + "\n")
	for i := top; i < len(rows) && i < top+th; i++ {
		line := lines[i+1]
		if i == m.checkCursor {
			line = styleCursor.Render(padRight(line, m.width))
		} else {
			line = strings.Replace(line, string(rows[i].Status), statusText(rows[i].Status), 1)
		}
		b.WriteString(line + "\n")
	}
	if m.checkCursor < len(rows) {
		c := rows[m.checkCursor]
		b.WriteString(styleDim.Render(strings.Repeat("─", m.width)) + "\n")
		fmt.Fprintf(&b, "%s %s on %s: %s\n", statusText(c.Status), c.ID, c.Target, c.Message)
		if len(c.Details) > 0 {
			var parts []string
			for _, kv := range output.FlattenFacts(c.Details) {
				parts = append(parts, kv[0]+"="+kv[1])
			}
			b.WriteString(styleDim.Render(strings.Join(parts, "  ")) + "\n")
		}
	}
	return b.String()
}

func (m Model) mapPane() string {
	var b strings.Builder
	net := m.cfg.Networks[m.network]
	var views []string
	for i, v := range mapViewNames {
		if i == m.mapView {
			v = styleCursor.Render(v)
		}
		views = append(views, v)
	}
	head := styleHead.Render("Map "+net) + "  " + strings.Join(views, " ")
	if m.snap != nil {
		c := m.snap.Counts()
		head += styleDim.Render(fmt.Sprintf("  saved %s · %d devices · %d links (%d confirmed, %d reported, %d inferred, %d assumed)",
			m.snap.FinishedAt.Local().Format("2006-01-02 15:04"), len(m.snap.Devices), len(m.snap.Links),
			c[topology.Confirmed], c[topology.Reported], c[topology.Inferred], c[topology.Assumed]))
	}
	b.WriteString(ansi.Truncate(head, m.width, "…") + "\n\n")
	b.WriteString(m.detail.View())
	return b.String()
}

func (m Model) mapContent() string {
	net := m.cfg.Networks[m.network]
	if m.snapErr != nil {
		if noSnapshot(m.snapErr) {
			return fmt.Sprintf("No saved map for network %s yet.\n\n"+
				"nav discover (or nav map --save) reads the network and saves one; the TUI draws\n"+
				"saved maps only, so it never contacts devices to draw this view.", net)
		}
		return "Could not load the saved map: " + m.snapErr.Error()
	}
	if m.snap == nil {
		return ""
	}
	var b strings.Builder
	switch m.mapView {
	case mapTree:
		if err := render.Text(&b, m.snap, render.Options{Hosts: m.hosts, ASCII: m.cfg.ASCII}); err != nil {
			return "draw: " + err.Error()
		}
	case mapLinks:
		if len(m.snap.Links) == 0 {
			return "The map has no links."
		}
		lines := table(render.LinkHeaders, render.LinkRows(m.snap), 0)
		b.WriteString(styleHead.Render(lines[0]) + "\n" + strings.Join(lines[1:], "\n") + "\n")
	case mapFindings:
		if len(m.findings) == 0 {
			return "No topology checks apply to this map."
		}
		body := make([][]string, len(m.findings))
		for i, f := range m.findings {
			body[i] = []string{f.Target, f.ID, string(f.Status), f.Message}
		}
		lines := table([]string{"device", "check", "status", "message"}, body, 0)
		b.WriteString(styleHead.Render(lines[0]) + "\n")
		for i, l := range lines[1:] {
			b.WriteString(strings.Replace(l, string(m.findings[i].Status), statusText(m.findings[i].Status), 1) + "\n")
		}
	}
	if m.snapPath != "" {
		b.WriteString("\n" + styleDim.Render(m.snapPath) + "\n")
	}
	return b.String()
}

func (m Model) helpView() string {
	help := `Navigator TUI. It only reads: collecting facts and running checks are the
same read-only operations as nav collect and nav check, the map is drawn
from the latest saved snapshot, and Drift compares saved baselines.

  1-5, tab          Inventory, Facts, Checks, Map, Drift
  j/k, ↑/↓          move; pgup/pgdown, g/G jump
  enter, →          scroll the detail pane; ← or esc goes back
  /                 filter targets: words match name, address, kind,
                    platform, transport or group; key=value matches labels
  c / C             collect facts from the selected / every listed target
  r / R             run checks on the selected / every listed target
  esc               cancel a running collect or check, clear the filter
  f                 Facts: filter keys and values (esc clears)
  s, t              Checks: cycle the status filter, only the selected target
  v, n, H, u        Map: tree/links/findings, next network, list hosts, reload
  enter, d, u       Drift: diff the baseline with the saved runs / the
                    targets now (read-only), reload the baselines
  w                 set up or change this site step by step (nav init);
                    the TUI closes, and opens again when it is done
  ?                 this help (any key closes it)
  q, ctrl+c         quit

The cli line at the bottom is the nav command that shows the same thing.`
	return styleBox.Render(help)
}

func (m Model) promptView() string {
	box := styleBox.Render(styleHead.Render("Password needed") + "\n\n" +
		m.prompt.label + m.pwInput.View() + "\n\n" +
		styleDim.Render("enter sends it to this run only · esc skips"))
	return lipgloss.Place(m.width, m.bodyHeight(), lipgloss.Center, lipgloss.Center, box)
}

// table lays out rows in columns. With width > 0 the last column is cut to
// fit; the first line is the header.
func table(head []string, rows [][]string, width int) []string {
	w := make([]int, len(head))
	for i, h := range head {
		w[i] = lipgloss.Width(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) {
				w[i] = max(w[i], lipgloss.Width(c))
			}
		}
	}
	for i := range w[:len(w)-1] {
		w[i] = min(w[i], 32)
	}
	line := func(r []string) string {
		var parts []string
		for i, c := range r {
			if i < len(r)-1 {
				parts = append(parts, padRight(ansi.Truncate(c, w[i], "…"), w[i]))
			} else {
				parts = append(parts, c)
			}
		}
		s := strings.Join(parts, "  ")
		if width > 0 {
			s = ansi.Truncate(s, width, "…")
		}
		return s
	}
	out := []string{line(head)}
	for _, r := range rows {
		out = append(out, line(r))
	}
	return out
}

func padRight(s string, w int) string {
	if d := w - lipgloss.Width(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

// fit pads or cuts s to exactly w columns and h lines.
func fit(s string, w, h int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > h {
		lines = lines[:h]
	}
	for len(lines) < h {
		lines = append(lines, "")
	}
	for i, l := range lines {
		lines[i] = padRight(ansi.Truncate(l, w, ""), w)
	}
	return strings.Join(lines, "\n")
}
