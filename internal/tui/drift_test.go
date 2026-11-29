package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jeubanks/navigator/pkg/drift"
)

type fakeDrift struct {
	diffs []string
}

func (f *fakeDrift) Baselines() ([]*drift.Baseline, error) {
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	return []*drift.Baseline{
		{Name: "golden", Note: "after install", CreatedAt: at},
		{Name: "pre-upgrade", CreatedAt: at.Add(time.Hour)},
	}, nil
}

func (f *fakeDrift) Diff(_ context.Context, from, to string) (*drift.Report, error) {
	f.diffs = append(f.diffs, from+" "+to)
	return &drift.Report{From: "baseline " + from, To: to, Compared: []string{"facts"}, Changes: []drift.Change{
		{Section: "facts", Target: "web-1", Item: "linux:system.kernel", Change: drift.Changed, Before: "6.8", After: "6.9"},
	}}, nil
}

func TestDriftView(t *testing.T) {
	fd := &fakeDrift{}
	m := New(Config{Backend: &fakeBackend{}, Targets: testTargets, InventoryPath: "lab.yaml", Scope: "acme/hq", Drift: fd})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 30})
	m = press(next.(Model), "5")
	v := m.View()
	for _, want := range []string{"5 Drift", "project acme/hq", "Drift acme/hq", "golden", "after install", "pre-upgrade", "cli: nav diff golden"} {
		if !strings.Contains(v, want) {
			t.Errorf("drift view lacks %q:\n%s", want, v)
		}
	}
	m = press(m, "j")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	m = next.(Model)
	if m.running == "" || cmd == nil {
		t.Fatal("d did not start a diff")
	}
	// Run the diff command and feed its result back.
	var done tea.Msg
	for _, c := range unbatch(cmd) {
		if msg := c(); msg != nil {
			if d, ok := msg.(driftDoneMsg); ok {
				done = d
			}
		}
	}
	if done == nil {
		t.Fatal("no diff result")
	}
	next, _ = m.Update(done)
	m = next.(Model)
	if len(fd.diffs) != 1 || fd.diffs[0] != "pre-upgrade live" {
		t.Errorf("diffs = %v", fd.diffs)
	}
	v = m.View()
	for _, want := range []string{"linux:system.kernel", "6.8", "6.9", "1 change(s)"} {
		if !strings.Contains(v, want) {
			t.Errorf("report lacks %q:\n%s", want, v)
		}
	}
}

func TestDriftViewWithoutBackend(t *testing.T) {
	m := newModel(&fakeBackend{})
	m = press(m, "5")
	if v := m.View(); !strings.Contains(v, "not available") || strings.Contains(v, "project ") {
		t.Errorf("view:\n%s", v)
	}
}

// unbatch flattens a tea.Batch into its commands, skipping ticks.
func unbatch(cmd tea.Cmd) []tea.Cmd {
	msg := cmd()
	if b, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Cmd
		for _, c := range b {
			if c != nil {
				out = append(out, c)
			}
		}
		return out
	}
	return []tea.Cmd{func() tea.Msg { return msg }}
}
