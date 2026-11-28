package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

type tab int

const (
	tabInventory tab = iota
	tabFacts
	tabChecks
	tabMap
	tabDrift
)

var tabNames = []string{"Inventory", "Facts", "Checks", "Map", "Drift"}

type pane int

const (
	paneList pane = iota
	paneDetail
)

// Map sub-views.
const (
	mapTree = iota
	mapLinks
	mapFindings
)

var mapViewNames = []string{"tree", "links", "findings"}

// Check status filters, cycled with s.
const (
	showAll = iota
	showProblems
	showFailed
)

var statusFilterNames = []string{"all", "warn+fail", "fail"}

// checkRow is one check result, or one target error, on the Checks tab.
type checkRow struct {
	module.CheckResult
	// source is the target the run was for ("map:<network>" for topology
	// checks), which can differ from Target.
	source string
}

// Model is the TUI's Bubble Tea model.
type Model struct {
	cfg Config

	width, height int
	tab           tab
	focus         pane
	help          bool

	// Target list, shared by the Inventory and Facts tabs.
	visible   []int // indexes into cfg.Targets after the filter
	cursor    int   // index into visible
	listTop   int
	filter    textinput.Model
	filtering bool

	// factFilter narrows the Facts pane to matching keys and values.
	factFilter    textinput.Model
	factFiltering bool

	detail viewport.Model

	facts     map[string][]engine.Result // by target name
	collected map[string]time.Time

	checks      []checkRow
	checkedAt   time.Time
	checkCursor int
	checkTop    int
	statusShow  int
	checkScope  bool // only the selected target's checks

	network  int // index into cfg.Networks
	snap     *topology.Snapshot
	snapPath string
	snapErr  error
	findings []module.CheckResult
	mapView  int
	hosts    bool

	baselines    []*drift.Baseline
	baselinesErr error
	baseCursor   int
	report       *drift.Report
	reportTo     string

	running string
	runOp   string
	cancel  context.CancelFunc
	spin    spinner.Model
	status  string

	prompt  *promptRequest
	pwInput textinput.Model

	// setup is set when the user asked for the setup wizard.
	setup bool
}

// New returns the TUI model for cfg.
func New(cfg Config) Model {
	if len(cfg.Networks) == 0 {
		cfg.Networks = []string{"default"}
	}
	if cfg.Network == "" {
		cfg.Network = cfg.Networks[0]
	}
	m := Model{
		cfg:       cfg,
		facts:     map[string][]engine.Result{},
		collected: map[string]time.Time{},
		detail:    viewport.New(80, 20),
		spin:      spinner.New(spinner.WithSpinner(spinner.Line)),
	}
	for i, n := range cfg.Networks {
		if n == cfg.Network {
			m.network = i
		}
	}
	m.filter = textinput.New()
	m.filter.Prompt = "/"
	m.filter.Placeholder = "name, address, group, kind, platform or key=value"
	m.factFilter = textinput.New()
	m.factFilter.Prompt = "facts /"
	m.factFilter.Placeholder = "key or value"
	m.pwInput = textinput.New()
	m.pwInput.EchoMode = textinput.EchoPassword
	m.pwInput.EchoCharacter = '*'
	m.pwInput.Prompt = ""
	m.applyFilter()
	m.loadSnapshot()
	return m
}

// Run starts the TUI on the terminal and returns when the user quits.
func Run(ctx context.Context, cfg Config) error {
	p := tea.NewProgram(New(cfg), tea.WithAltScreen(), tea.WithContext(ctx))
	final, err := p.Run()
	cfg.Prompter.close()
	if m, ok := final.(Model); ok && m.cancel != nil {
		m.cancel()
	}
	if errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil
	}
	if m, ok := final.(Model); ok && err == nil && m.setup {
		return ErrSetup
	}
	return err
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	return m.waitPrompt()
}

// Messages from commands.
type (
	promptMsg  promptRequest
	runDoneMsg struct {
		op      string
		targets []string
		results []engine.Result
		err     error
		took    time.Duration
	}
)

func (m Model) waitPrompt() tea.Cmd {
	if m.cfg.Prompter == nil {
		return nil
	}
	p := m.cfg.Prompter
	return func() tea.Msg {
		select {
		case r := <-p.reqs:
			return promptMsg(r)
		case <-p.done:
			return nil
		}
	}
}

// selected returns the target under the cursor.
func (m Model) selected() (inventory.Target, bool) {
	if m.cursor < 0 || m.cursor >= len(m.visible) {
		return inventory.Target{}, false
	}
	return m.cfg.Targets[m.visible[m.cursor]], true
}

// shown returns the targets the filter leaves.
func (m Model) shown() []inventory.Target {
	out := make([]inventory.Target, len(m.visible))
	for i, ix := range m.visible {
		out[i] = m.cfg.Targets[ix]
	}
	return out
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.layout()
		return m, nil
	case promptMsg:
		r := promptRequest(msg)
		m.prompt = &r
		m.pwInput.SetValue("")
		return m, m.pwInput.Focus()
	case runDoneMsg:
		return m.finishRun(msg), nil
	case driftDoneMsg:
		return m.finishDiff(msg), nil
	case spinner.TickMsg:
		if m.running == "" {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case tea.KeyMsg:
		return m.key(msg)
	case tea.MouseMsg:
		var cmd tea.Cmd
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m Model) key(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	if k == "ctrl+c" {
		return m.quit()
	}
	if m.prompt != nil {
		switch k {
		case "enter":
			m.prompt.reply <- promptReply{value: m.pwInput.Value()}
		case "esc":
			m.prompt.reply <- promptReply{err: ErrCancelled}
		default:
			var cmd tea.Cmd
			m.pwInput, cmd = m.pwInput.Update(msg)
			return m, cmd
		}
		m.prompt = nil
		m.pwInput.SetValue("")
		m.pwInput.Blur()
		return m, m.waitPrompt()
	}
	if m.filtering {
		switch k {
		case "enter":
			m.filtering = false
			m.filter.Blur()
		case "esc":
			m.filtering = false
			m.filter.Blur()
			m.filter.SetValue("")
			m.applyFilter()
		default:
			var cmd tea.Cmd
			m.filter, cmd = m.filter.Update(msg)
			m.applyFilter()
			return m, cmd
		}
		m.refresh()
		return m, nil
	}
	if m.factFiltering {
		switch k {
		case "enter":
			m.factFiltering = false
			m.factFilter.Blur()
		case "esc":
			m.factFiltering = false
			m.factFilter.Blur()
			m.factFilter.SetValue("")
		default:
			var cmd tea.Cmd
			m.factFilter, cmd = m.factFilter.Update(msg)
			m.refresh()
			m.detail.GotoTop()
			return m, cmd
		}
		m.refresh()
		return m, nil
	}
	if m.help {
		m.help = false
		if k != "q" {
			return m, nil
		}
	}
	switch k {
	case "q":
		return m.quit()
	case "w":
		m.setup = true
		return m.quit()
	case "?":
		m.help = true
		return m, nil
	case "1", "2", "3", "4", "5":
		m.setTab(tab(k[0] - '1'))
		return m, nil
	case "tab":
		m.setTab((m.tab + 1) % tab(len(tabNames)))
		return m, nil
	case "shift+tab":
		m.setTab((m.tab + tab(len(tabNames)) - 1) % tab(len(tabNames)))
		return m, nil
	case "/":
		if m.tab != tabMap && m.tab != tabDrift {
			m.filtering = true
			m.focus = paneList
			return m, m.filter.Focus()
		}
	case "f":
		if m.tab == tabFacts {
			m.factFiltering = true
			return m, m.factFilter.Focus()
		}
	case "esc":
		if m.running != "" && m.cancel != nil {
			m.cancel()
			m.status = "cancelling " + m.running
			return m, nil
		}
		if m.tab == tabFacts && m.factFilter.Value() != "" {
			m.factFilter.SetValue("")
			m.refresh()
			return m, nil
		}
		if m.focus == paneDetail && m.tab != tabMap && m.tab != tabDrift {
			m.focus = paneList
			return m, nil
		}
		if m.filter.Value() != "" {
			m.filter.SetValue("")
			m.applyFilter()
			m.refresh()
		}
		return m, nil
	case "c", "C", "r", "R":
		return m.startRun(k)
	}
	switch m.tab {
	case tabChecks:
		return m.checksKey(k)
	case tabMap:
		return m.mapKey(msg)
	case tabDrift:
		return m.driftKey(msg)
	default:
		return m.listKey(msg)
	}
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	if m.cancel != nil {
		m.cancel()
	}
	if m.prompt != nil {
		m.prompt.reply <- promptReply{err: ErrCancelled}
		m.prompt = nil
	}
	m.cfg.Prompter.close()
	return m, tea.Quit
}

func (m *Model) setTab(t tab) {
	if t == tabMap && m.tab != tabMap {
		m.loadSnapshot()
	}
	if t == tabDrift && m.tab != tabDrift {
		m.loadBaselines()
	}
	m.tab = t
	if t == tabMap || t == tabDrift {
		m.focus = paneDetail
	} else if m.focus == paneDetail && t == tabChecks {
		m.focus = paneList
	}
	m.layout()
}

// listKey handles the target list and the detail pane beside it.
func (m Model) listKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	if m.focus == paneDetail {
		switch k {
		case "left", "h":
			m.focus = paneList
			return m, nil
		}
		var cmd tea.Cmd
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}
	switch k {
	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case "pgup":
		m.moveCursor(-m.bodyHeight())
	case "pgdown":
		m.moveCursor(m.bodyHeight())
	case "home", "g":
		m.moveCursor(-len(m.visible))
	case "end", "G":
		m.moveCursor(len(m.visible))
	case "right", "l", "enter":
		if len(m.visible) > 0 {
			m.focus = paneDetail
		}
	}
	return m, nil
}

func (m *Model) moveCursor(d int) {
	m.cursor = clamp(m.cursor+d, len(m.visible)-1)
	m.refresh()
}

func (m Model) checksKey(k string) (tea.Model, tea.Cmd) {
	rows := m.checkRows()
	switch k {
	case "up", "k":
		m.checkCursor--
	case "down", "j":
		m.checkCursor++
	case "pgup":
		m.checkCursor -= m.checkTableHeight()
	case "pgdown":
		m.checkCursor += m.checkTableHeight()
	case "home", "g":
		m.checkCursor = 0
	case "end", "G":
		m.checkCursor = len(rows) - 1
	case "s":
		m.statusShow = (m.statusShow + 1) % len(statusFilterNames)
		m.checkCursor = 0
	case "t":
		m.checkScope = !m.checkScope
		m.checkCursor = 0
	}
	m.checkCursor = clamp(m.checkCursor, len(m.checkRows())-1)
	return m, nil
}

func (m Model) mapKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "v":
		m.mapView = (m.mapView + 1) % len(mapViewNames)
		m.refresh()
		m.detail.GotoTop()
		return m, nil
	case "n":
		m.network = (m.network + 1) % len(m.cfg.Networks)
		m.loadSnapshot()
		m.detail.GotoTop()
		return m, nil
	case "H":
		m.hosts = !m.hosts
		m.refresh()
		return m, nil
	case "u":
		m.loadSnapshot()
		m.status = "reloaded the saved map"
		return m, nil
	}
	var cmd tea.Cmd
	m.detail, cmd = m.detail.Update(msg)
	return m, cmd
}

// startRun collects (c, C) or checks (r, R) the selected target or every
// target shown.
func (m Model) startRun(k string) (tea.Model, tea.Cmd) {
	if m.running != "" {
		m.status = m.running + " is still running (esc cancels it)"
		return m, nil
	}
	var targets []inventory.Target
	if k == "C" || k == "R" {
		targets = m.shown()
	} else if t, ok := m.selected(); ok {
		targets = []inventory.Target{t}
	}
	if len(targets) == 0 {
		m.status = "no target selected"
		return m, nil
	}
	op := "collect"
	if k == "r" || k == "R" {
		op = "check"
	}
	all := len(targets) == len(m.cfg.Targets)
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.Name
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.runOp = op
	m.running = fmt.Sprintf("%s on %s", op, countOf(names))
	m.status = ""
	b, network := m.cfg.Backend, m.cfg.Networks[m.network]
	run := func() tea.Msg {
		start := time.Now()
		var res []engine.Result
		var err error
		if op == "collect" {
			res, err = b.Collect(ctx, targets)
		} else {
			res, err = b.Check(ctx, targets, network, all)
		}
		return runDoneMsg{op: op, targets: names, results: res, err: err, took: time.Since(start)}
	}
	return m, tea.Batch(m.spin.Tick, run)
}

func countOf(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return fmt.Sprintf("%d targets", len(names))
}

func (m Model) finishRun(msg runDoneMsg) Model {
	m.running, m.cancel = "", nil
	if msg.err != nil {
		m.status = fmt.Sprintf("%s failed: %v", msg.op, msg.err)
		return m
	}
	errs := 0
	for _, r := range msg.results {
		if r.Error != "" {
			errs++
		}
	}
	took := msg.took.Round(100 * time.Millisecond)
	if msg.op == "collect" {
		now := time.Now()
		for _, n := range msg.targets {
			delete(m.facts, n)
			m.collected[n] = now
		}
		for _, r := range msg.results {
			m.facts[r.Target] = append(m.facts[r.Target], r)
		}
		m.status = fmt.Sprintf("collected %s in %s", countOf(msg.targets), took)
		if m.tab != tabFacts {
			m.setTab(tabFacts)
		}
	} else {
		m.mergeChecks(msg.targets, msg.results)
		m.status = fmt.Sprintf("checked %s in %s", countOf(msg.targets), took)
		if m.tab != tabChecks {
			m.setTab(tabChecks)
		}
		m.loadSnapshot()
	}
	if errs > 0 {
		m.status += fmt.Sprintf(", %d with errors", errs)
	}
	m.refresh()
	return m
}

// mergeChecks replaces the checks of the targets just run, and every
// topology check, with the new results.
func (m *Model) mergeChecks(targets []string, results []engine.Result) {
	ran := map[string]bool{}
	for _, t := range targets {
		ran[t] = true
	}
	keep := m.checks[:0]
	for _, c := range m.checks {
		if !ran[c.source] && c.Module != "topology" {
			keep = append(keep, c)
		}
	}
	m.checks = keep
	for _, r := range results {
		if r.Error != "" {
			m.checks = append(m.checks, checkRow{source: r.Target, CheckResult: module.CheckResult{
				ID: "-", Module: dash(r.Module), Target: r.Target, Status: module.StatusError, Message: r.Error,
			}})
		}
		for _, c := range r.Checks {
			if c.Target == "" {
				c.Target = r.Target
			}
			m.checks = append(m.checks, checkRow{source: r.Target, CheckResult: c})
		}
	}
	sort.SliceStable(m.checks, func(i, j int) bool {
		a, b := m.checks[i], m.checks[j]
		if ra, rb := sortRank(a.Status), sortRank(b.Status); ra != rb {
			return ra > rb
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.ID < b.ID
	})
	m.checkedAt = time.Now()
	m.checkCursor = 0
}

// sortRank orders the Checks tab: problems first, skips last.
func sortRank(s module.Status) int {
	if s == module.StatusSkip {
		return 0
	}
	return statusRank(s)
}

// statusRank orders statuses from best to worst.
func statusRank(s module.Status) int {
	return map[module.Status]int{module.StatusPass: 1, module.StatusSkip: 2, module.StatusWarn: 3, module.StatusFail: 4, module.StatusError: 5}[s]
}

// checkRows is the Checks tab after the status and target filters.
func (m Model) checkRows() []checkRow {
	t, hasSel := m.selected()
	var out []checkRow
	for _, c := range m.checks {
		switch m.statusShow {
		case showProblems:
			if statusRank(c.Status) < statusRank(module.StatusWarn) {
				continue
			}
		case showFailed:
			if !c.Status.Failed() {
				continue
			}
		}
		if m.checkScope && hasSel && c.Target != t.Name && c.source != t.Name {
			continue
		}
		out = append(out, c)
	}
	return out
}

// worst returns the worst check status of a target, or "" before checks.
func (m Model) worst(name string) module.Status {
	var w module.Status
	for _, c := range m.checks {
		if (c.Target == name || c.source == name) && statusRank(c.Status) > statusRank(w) {
			w = c.Status
		}
	}
	return w
}

// applyFilter recomputes the visible targets, keeping the cursor on the
// same target when it is still shown.
func (m *Model) applyFilter() {
	cur := -1
	if m.cursor < len(m.visible) && len(m.visible) > 0 {
		cur = m.visible[m.cursor]
	}
	q := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	m.visible = m.visible[:0]
	m.cursor = 0
	for i, t := range m.cfg.Targets {
		if matches(t, q) {
			if i == cur {
				m.cursor = len(m.visible)
			}
			m.visible = append(m.visible, i)
		}
	}
	m.refresh()
}

// matches reports whether every word of q matches t: key=value against
// labels, anything else as a substring of the name, address, kind,
// platform, transport or a group.
func matches(t inventory.Target, q string) bool {
	for _, w := range strings.Fields(q) {
		if k, v, ok := strings.Cut(w, "="); ok {
			found := false
			for lk, lv := range t.Labels {
				if strings.EqualFold(lk, k) && strings.Contains(strings.ToLower(lv), v) {
					found = true
				}
			}
			if !found {
				return false
			}
			continue
		}
		hay := []string{t.Name, t.Address, string(t.Kind), t.Platform, t.Transport}
		hay = append(hay, t.Groups...)
		found := false
		for _, h := range hay {
			if strings.Contains(strings.ToLower(h), w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// loadSnapshot reads the current network's latest saved map.
func (m *Model) loadSnapshot() {
	m.snap, m.snapPath, m.snapErr, m.findings = nil, "", nil, nil
	if m.cfg.Backend == nil {
		return
	}
	s, path, err := m.cfg.Backend.Snapshot(m.cfg.Networks[m.network])
	if err != nil {
		m.snapErr = err
	} else {
		m.snap, m.snapPath = s, path
		m.findings = m.cfg.Backend.MapChecks(s)
		sort.SliceStable(m.findings, func(i, j int) bool {
			return sortRank(m.findings[i].Status) > sortRank(m.findings[j].Status)
		})
	}
	m.refresh()
}

// clamp keeps an index v within 0..hi (0 when hi < 0).
func clamp(v, hi int) int {
	if hi < 0 {
		return 0
	}
	return max(0, min(v, hi))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

var _ tea.Model = Model{}

// Styles. Lip Gloss drops colours on terminals without them.
var (
	styleTitle    = lipgloss.NewStyle().Bold(true)
	styleTab      = lipgloss.NewStyle().Padding(0, 1)
	styleTabOn    = lipgloss.NewStyle().Padding(0, 1).Bold(true).Reverse(true)
	styleDim      = lipgloss.NewStyle().Faint(true)
	styleCursor   = lipgloss.NewStyle().Reverse(true)
	styleCursorLo = lipgloss.NewStyle().Underline(true)
	styleHead     = lipgloss.NewStyle().Bold(true)
	styleBox      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)
	statusStyles  = map[module.Status]lipgloss.Style{
		module.StatusPass:  lipgloss.NewStyle().Foreground(lipgloss.Color("2")),
		module.StatusSkip:  lipgloss.NewStyle().Faint(true),
		module.StatusWarn:  lipgloss.NewStyle().Foreground(lipgloss.Color("3")),
		module.StatusFail:  lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true),
		module.StatusError: lipgloss.NewStyle().Foreground(lipgloss.Color("5")).Bold(true),
	}
)

func statusText(s module.Status) string {
	if st, ok := statusStyles[s]; ok {
		return st.Render(string(s))
	}
	return string(s)
}

// noSnapshot reports whether err only means that no map was saved yet.
func noSnapshot(err error) bool { return errors.Is(err, topology.ErrNoSnapshot) }
