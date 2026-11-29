package tui

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/exp/teatest"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

// fakeBackend answers like the CLI backend, from canned data.
type fakeBackend struct {
	prompter *Prompter

	mu        sync.Mutex
	collected [][]string
	checked   [][]string
	password  string
	snap      *topology.Snapshot
}

func names(ts []inventory.Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Name
	}
	return out
}

func (f *fakeBackend) Collect(_ context.Context, ts []inventory.Target) ([]engine.Result, error) {
	f.mu.Lock()
	f.collected = append(f.collected, names(ts))
	f.mu.Unlock()
	var out []engine.Result
	for _, t := range ts {
		if t.Name == "sw-down" {
			out = append(out, engine.Result{Target: t.Name, Module: "mikrotik", Error: "dial tcp: connection refused"})
			continue
		}
		out = append(out, engine.Result{Target: t.Name, Module: "linux", Facts: &module.Facts{
			Module: "linux", Target: t.Name,
			Data: map[string]any{"hostname": t.Name, "os": map[string]any{"id": "rocky", "version": "9.4"}},
		}})
	}
	return out, nil
}

func (f *fakeBackend) Check(_ context.Context, ts []inventory.Target, _ string, _ bool) ([]engine.Result, error) {
	if f.prompter != nil {
		pw, err := f.prompter.Ask("[sudo] password for john@web-1: ")
		if err != nil {
			return nil, err
		}
		f.mu.Lock()
		f.password = pw
		f.mu.Unlock()
	}
	f.mu.Lock()
	f.checked = append(f.checked, names(ts))
	f.mu.Unlock()
	var out []engine.Result
	for _, t := range ts {
		out = append(out, engine.Result{Target: t.Name, Module: "linux", Checks: []module.CheckResult{
			{ID: "linux.load", Module: "linux", Target: t.Name, Status: module.StatusPass, Message: "load 0.10"},
			{ID: "linux.filesystems", Module: "linux", Target: t.Name, Status: module.StatusWarn, Message: "/var 91% full"},
		}})
	}
	out = append(out, engine.Result{Target: "map:default", Module: "topology", Checks: []module.CheckResult{
		{ID: topology.CheckMTU, Module: "topology", Target: "sw-core", Status: module.StatusFail, Message: "ether1 1500 vs 9000"},
	}})
	return out, nil
}

func (f *fakeBackend) Snapshot(string) (*topology.Snapshot, string, error) {
	if f.snap == nil {
		return nil, "", topology.ErrNoSnapshot
	}
	return f.snap, "/state/default/snap.json", nil
}

func (f *fakeBackend) MapChecks(*topology.Snapshot) []module.CheckResult {
	return []module.CheckResult{{ID: topology.CheckLoop, Module: "topology", Target: "sw-core", Status: module.StatusPass, Message: "no loop"}}
}

func (f *fakeBackend) Modules(t inventory.Target) []string {
	if t.Platform == "linux" {
		return []string{"linux (collect, check, map)"}
	}
	return nil
}

var testTargets = []inventory.Target{
	{Name: "web-1", Kind: inventory.KindHost, Platform: "linux", Address: "10.0.0.11", Transport: "ssh",
		Groups: []string{"lab", "web"}, Labels: map[string]string{"site": "dc1", "role": "web"}, Vars: map[string]any{"sudo": true},
		User: "ops", Origins: map[string]string{"user": "access linux (platform linux)", "transport": "defaults"}},
	{Name: "web-2", Kind: inventory.KindHost, Platform: "linux", Address: "10.0.0.12", Transport: "ssh",
		Groups: []string{"web"}, Labels: map[string]string{"site": "dc2"}},
	{Name: "sw-down", Kind: inventory.KindSwitch, Platform: "routeros", Address: "10.0.0.2", Transport: "ssh",
		Groups: []string{"lab", "switches"}},
}

func testSnapshot() *topology.Snapshot {
	return &topology.Snapshot{
		Network: "default", Root: "sw-core", FinishedAt: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC),
		Devices: []topology.Device{
			{ID: "sw-core", Name: "sw-core", Role: topology.RoleSwitch, Managed: true, Targets: []string{"sw-core"}},
			{ID: "web-1", Name: "web-1", Role: topology.RoleHost, Managed: true, Targets: []string{"web-1"}},
		},
		Links: []topology.Link{{
			A: topology.Endpoint{Device: "sw-core", Interface: "ether2"}, B: topology.Endpoint{Device: "web-1", Interface: "eth0"},
			Kind: topology.LinkKind("ethernet"), Confidence: topology.Confirmed,
			Evidence: []topology.Evidence{{Source: "sw-core", Method: "lldp"}},
		}},
	}
}

func newModel(f *fakeBackend) Model {
	m := New(Config{Backend: f, Targets: testTargets, InventoryPath: "lab.yaml", InventoryFlag: "lab.yaml", Prompter: f.prompter})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	return next.(Model)
}

func press(m Model, keys ...string) Model {
	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	return m
}

func TestInventoryViewAndFilter(t *testing.T) {
	m := newModel(&fakeBackend{})
	v := m.View()
	for _, want := range []string{"1 Inventory", "lab.yaml · 3 targets", "web-1", "web-2", "sw-down",
		"10.0.0.11", "role=web, site=dc1", "sudo: true", "ops  ← access linux (platform linux)", "ssh  ← defaults", "linux (collect, check, map)", "cli: nav inventory list -t web-1 -i lab.yaml"} {
		if !strings.Contains(v, want) {
			t.Errorf("inventory view lacks %q:\n%s", want, v)
		}
	}

	m = press(m, "/", "s", "i", "t", "e", "=", "d", "c", "2", "enter")
	if len(m.visible) != 1 || m.cfg.Targets[m.visible[0]].Name != "web-2" {
		t.Fatalf("label filter kept %v", m.visible)
	}
	if v := m.View(); !strings.Contains(v, "filter: site=dc2 (1 of 3)") || strings.Contains(v, "sw-down") {
		t.Errorf("filtered view:\n%s", v)
	}
	m = press(m, "esc")
	if len(m.visible) != 3 {
		t.Errorf("esc kept the filter: %v", m.visible)
	}
	m = press(m, "/", "s", "w", "i", "t", "c", "h", "enter")
	if len(m.visible) != 1 || m.cfg.Targets[m.visible[0]].Name != "sw-down" {
		t.Errorf("group filter kept %v", m.visible)
	}
}

func TestMatches(t *testing.T) {
	tg := testTargets[0]
	for q, want := range map[string]bool{
		"":             true,
		"web":          true,
		"10.0.0.1":     true,
		"lab linux":    true,
		"role=web":     true,
		"role=db":      false,
		"switch":       false,
		"site=dc1 lab": true,
	} {
		if got := matches(tg, q); got != want {
			t.Errorf("matches(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestMapViews(t *testing.T) {
	f := &fakeBackend{}
	m := newModel(f)
	m = press(m, "4")
	if v := m.View(); !strings.Contains(v, "No saved map for network default") || !strings.Contains(v, "cli: nav map -i lab.yaml") {
		t.Errorf("map view without a snapshot:\n%s", v)
	}
	f.snap = testSnapshot()
	m = press(m, "u")
	v := m.View()
	for _, want := range []string{"Map default", "2 devices · 1 links (1 confirmed", "sw-core", "web-1"} {
		if !strings.Contains(v, want) {
			t.Errorf("map tree lacks %q:\n%s", want, v)
		}
	}
	m = press(m, "v")
	if v := m.View(); !strings.Contains(v, "ether2") || !strings.Contains(v, "eth0") || !strings.Contains(v, "cli: nav map links") {
		t.Errorf("links view:\n%s", v)
	}
	m = press(m, "v")
	if v := m.View(); !strings.Contains(v, "topology.loop") || !strings.Contains(v, "cli: nav map check") {
		t.Errorf("findings view:\n%s", v)
	}
}

func TestTinyTerminal(t *testing.T) {
	m := New(Config{Backend: &fakeBackend{}, Targets: testTargets})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 5})
	if v := next.(Model).View(); !strings.Contains(v, "needs at least") {
		t.Errorf("tiny view: %q", v)
	}
}

func waitFor(t *testing.T, tm *teatest.TestModel, want ...string) {
	t.Helper()
	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		for _, w := range want {
			if !bytes.Contains(b, []byte(w)) {
				return false
			}
		}
		return true
	}, teatest.WithDuration(5*time.Second), teatest.WithCheckInterval(20*time.Millisecond))
}

// TestCollectAndCheck drives the program end to end: collect one target,
// collect all, then a check run that asks for a sudo password.
func TestCollectAndCheck(t *testing.T) {
	f := &fakeBackend{prompter: NewPrompter()}
	tm := teatest.NewTestModel(t, New(Config{Backend: f, Targets: testTargets, InventoryPath: "lab.yaml", Prompter: f.prompter}),
		teatest.WithInitialTermSize(120, 30))
	waitFor(t, tm, "1 Inventory", "web-1")

	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	waitFor(t, tm, "collected web-1", "hostname", "os.version", "9.4")

	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("C")})
	waitFor(t, tm, "collected 3 targets", "1 with errors")

	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("R")})
	waitFor(t, tm, "Password needed", "[sudo] password for john@web-1")
	tm.Type("s3cret")
	tm.Send(tea.KeyMsg{Type: tea.KeyEnter})
	waitFor(t, tm, "checked 3 targets", "topology.mtu-mismatch", "/var 91% full")

	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	final := tm.FinalModel(t, teatest.WithFinalTimeout(5*time.Second)).(Model)

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.password != "s3cret" {
		t.Errorf("backend got password %q", f.password)
	}
	if len(f.collected) != 2 || strings.Join(f.collected[0], ",") != "web-1" || len(f.collected[1]) != 3 {
		t.Errorf("collect calls %v", f.collected)
	}
	if len(f.checked) != 1 || len(f.checked[0]) != 3 {
		t.Errorf("check calls %v", f.checked)
	}
	if final.tab != tabChecks {
		t.Errorf("ended on tab %d, want Checks", final.tab)
	}
	// The topology failure sorts first; warnings before passes.
	if rows := final.checkRows(); len(rows) != 7 || rows[0].Status != module.StatusFail || rows[len(rows)-1].Status != module.StatusPass {
		t.Errorf("check rows %+v", rows)
	}
	if got := final.worst("sw-core"); got != module.StatusFail {
		t.Errorf("worst(sw-core) = %q", got)
	}
	final = press(final, "s", "s")
	if rows := final.checkRows(); len(rows) != 1 {
		t.Errorf("fail filter kept %d rows", len(rows))
	}
}

// TestPromptCancel checks that esc on a prompt fails the run instead of
// hanging it.
func TestPromptCancel(t *testing.T) {
	f := &fakeBackend{prompter: NewPrompter()}
	tm := teatest.NewTestModel(t, New(Config{Backend: f, Targets: testTargets, Prompter: f.prompter}),
		teatest.WithInitialTermSize(100, 30))
	waitFor(t, tm, "web-1")
	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	waitFor(t, tm, "Password needed")
	tm.Send(tea.KeyMsg{Type: tea.KeyEsc})
	waitFor(t, tm, "check failed: password prompt cancelled")
	tm.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	tm.WaitFinished(t, teatest.WithFinalTimeout(5*time.Second))
}

func TestPrompterClosedReturnsCancelled(t *testing.T) {
	p := NewPrompter()
	p.close()
	if _, err := p.Ask("x"); !errors.Is(err, ErrCancelled) {
		t.Errorf("Ask after close = %v", err)
	}
}

func TestFactsFilter(t *testing.T) {
	f := &fakeBackend{}
	m := newModel(f)
	res, _ := f.Collect(context.Background(), testTargets[:1])
	next, _ := m.Update(runDoneMsg{op: "collect", targets: []string{"web-1"}, results: res})
	m = next.(Model)
	if m.tab != tabFacts || !strings.Contains(m.View(), "hostname") {
		t.Fatalf("after collect:\n%s", m.View())
	}
	m = press(m, "f", "r", "o", "c", "k", "enter")
	v := m.View()
	if !strings.Contains(v, "os.id") || strings.Contains(v, "hostname") || !strings.Contains(v, "facts filter: rock") {
		t.Errorf("facts filter view:\n%s", v)
	}
	m = press(m, "esc")
	if !strings.Contains(m.View(), "hostname") {
		t.Errorf("esc kept the facts filter")
	}
}
