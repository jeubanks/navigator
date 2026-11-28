package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/module"
)

// DriftBackend lists the site's baselines and compares them, with the
// same code as nav baseline list and nav diff. Optional: without it the
// Drift view says how to get one.
type DriftBackend interface {
	// Baselines lists the current site's baselines, oldest first.
	Baselines() ([]*drift.Baseline, error)
	// Diff compares baseline from with to: "latest" (the saved runs and
	// maps, contacting nothing) or "live" (collect and check now).
	Diff(ctx context.Context, from, to string) (*drift.Report, error)
}

// driftListRows is how many baselines the Drift view lists at once.
const driftListRows = 6

type driftDoneMsg struct {
	from, to string
	rep      *drift.Report
	err      error
	took     time.Duration
}

func (m *Model) loadBaselines() {
	m.baselines, m.baselinesErr = nil, nil
	if m.cfg.Drift == nil {
		return
	}
	m.baselines, m.baselinesErr = m.cfg.Drift.Baselines()
	m.baseCursor = clamp(m.baseCursor, 0, len(m.baselines)-1)
}

// driftListHeight is the lines the baseline list takes above the report.
func (m Model) driftListHeight() int {
	return min(max(1, len(m.baselines)), driftListRows) + 3 // title, table head, rows, blank
}

func (m Model) driftKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k := msg.String(); k {
	case "up", "k":
		m.baseCursor = clamp(m.baseCursor-1, 0, len(m.baselines)-1)
		return m, nil
	case "down", "j":
		m.baseCursor = clamp(m.baseCursor+1, 0, len(m.baselines)-1)
		return m, nil
	case "u":
		m.loadBaselines()
		m.layout()
		m.status = "reloaded the baselines"
		return m, nil
	case "enter", "d":
		to := "latest"
		if k == "d" {
			to = "live"
		}
		return m.startDiff(to)
	}
	var cmd tea.Cmd
	m.detail, cmd = m.detail.Update(msg)
	return m, cmd
}

func (m Model) startDiff(to string) (tea.Model, tea.Cmd) {
	if m.running != "" {
		m.status = m.running + " is still running (esc cancels it)"
		return m, nil
	}
	if m.cfg.Drift == nil || len(m.baselines) == 0 {
		m.status = "no baseline to compare (nav baseline save <name> makes one)"
		return m, nil
	}
	from := m.baselines[m.baseCursor].Name
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.runOp = "diff"
	m.running = fmt.Sprintf("diff %s against %s", from, to)
	m.status = ""
	b := m.cfg.Drift
	run := func() tea.Msg {
		start := time.Now()
		rep, err := b.Diff(ctx, from, to)
		return driftDoneMsg{from: from, to: to, rep: rep, err: err, took: time.Since(start)}
	}
	return m, tea.Batch(run, m.spin.Tick)
}

func (m Model) finishDiff(msg driftDoneMsg) Model {
	if m.cancel != nil {
		m.cancel()
	}
	m.cancel, m.running, m.runOp = nil, "", ""
	if msg.err != nil {
		m.status = "diff failed: " + msg.err.Error()
		return m
	}
	m.report, m.reportTo = msg.rep, msg.to
	m.status = fmt.Sprintf("%s → %s: %d change(s) in %s", msg.rep.From, msg.rep.To, len(msg.rep.Changes), msg.took.Round(time.Millisecond))
	m.refresh()
	m.detail.GotoTop()
	return m
}

func (m Model) driftPane() string {
	var b strings.Builder
	head := styleHead.Render("Drift " + m.cfg.Scope)
	b.WriteString(ansi.Truncate(head, m.width, "…") + "\n")
	switch {
	case m.cfg.Drift == nil:
		b.WriteString("Baselines are not available here.\n\n")
	case m.baselinesErr != nil:
		b.WriteString("Could not list the baselines: " + m.baselinesErr.Error() + "\n\n")
	case len(m.baselines) == 0:
		b.WriteString(styleDim.Render("No baselines in this site yet: nav baseline save <name> takes one.") + "\n\n")
	default:
		rows := make([][]string, len(m.baselines))
		for i, bl := range m.baselines {
			rows[i] = []string{bl.Name, bl.CreatedAt.Local().Format("2006-01-02 15:04"), fmt.Sprint(len(bl.Targets)), bl.Note}
		}
		lines := table([]string{"baseline", "created", "targets", "note"}, rows, m.width)
		b.WriteString(styleHead.Render(lines[0]) + "\n")
		top := clamp(m.baseCursor-driftListRows+1, 0, max(0, len(rows)-driftListRows))
		for i := top; i < min(len(rows), top+driftListRows); i++ {
			l := lines[i+1]
			if i == m.baseCursor {
				l = styleCursor.Render(l)
			}
			b.WriteString(l + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString(m.detail.View())
	return b.String()
}

func (m Model) driftContent() string {
	if m.report == nil {
		return "enter compares the selected baseline with the latest saved runs and maps (contacts nothing);\n" +
			"d compares it with the targets now (the same read-only collect and check as nav diff)."
	}
	r := m.report
	var b strings.Builder
	fmt.Fprintf(&b, "%s → %s · compared %s", r.From, r.To, strings.Join(r.Compared, ", "))
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&b, " · not compared: %s", strings.Join(r.Skipped, ", "))
	}
	if r.Ignored > 0 {
		fmt.Fprintf(&b, " · %d volatile left out", r.Ignored)
	}
	b.WriteString("\n\n")
	if len(r.Changes) == 0 {
		b.WriteString("No drift: nothing changed.\n")
		return b.String()
	}
	rows := make([][]string, len(r.Changes))
	for i, c := range r.Changes {
		rows[i] = []string{c.Section, c.Target, c.Item, c.Change, orDash(c.Before), orDash(c.After)}
	}
	lines := table([]string{"section", "target", "item", "change", "before", "after"}, rows, 0)
	b.WriteString(styleHead.Render(lines[0]) + "\n")
	for i, l := range lines[1:] {
		switch r.Changes[i].Change {
		case drift.Added:
			l = statusStyles[module.StatusPass].Render(l)
		case drift.Removed:
			l = statusStyles[module.StatusFail].Render(l)
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
