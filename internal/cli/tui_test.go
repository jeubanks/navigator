package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/internal/tui"
	"github.com/jeubanks/navigator/pkg/topology"
)

func TestTUICommand(t *testing.T) {
	t.Setenv("NAVIGATOR_STATE_DIR", t.TempDir())
	var got tui.Config
	defer func(old func(context.Context, tui.Config) error) { runTUI = old }(runTUI)
	runTUI = func(_ context.Context, cfg tui.Config) error {
		got = cfg
		return nil
	}
	if _, err := run(t, "tui", "-i", exampleInventory, "-g", "lab", "--network", "lab"); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tg := range got.Targets {
		names = append(names, tg.Name)
	}
	if strings.Join(names, ",") != "localhost,web-1,lab-1" {
		t.Errorf("targets = %v", names)
	}
	if got.InventoryPath != exampleInventory || got.InventoryFlag != exampleInventory {
		t.Errorf("inventory path %q, flag %q", got.InventoryPath, got.InventoryFlag)
	}
	if len(got.Networks) < 2 || got.Networks[0] != "lab" || got.Networks[1] != "default" || got.Network != "lab" {
		t.Errorf("networks = %v, first %q", got.Networks, got.Network)
	}
	if got.Prompter == nil {
		t.Error("no prompter")
	}
	b := got.Backend
	if mods := b.Modules(got.Targets[1]); !slices.ContainsFunc(mods, func(s string) bool { return strings.HasPrefix(s, "linux (") }) {
		t.Errorf("modules for web-1 = %v", mods)
	}
	if _, _, err := b.Snapshot("lab"); !errors.Is(err, topology.ErrNoSnapshot) {
		t.Errorf("snapshot with an empty state dir: %v", err)
	}
	// With a saved map, Snapshot loads it and MapChecks runs the topology checks.
	s := topology.Build(nil, topology.BuildOptions{Network: "lab"})
	if _, err := (topology.Store{Dir: filepath.Join(os.Getenv("NAVIGATOR_STATE_DIR"), "scans")}).Save(s); err != nil {
		t.Fatal(err)
	}
	loaded, path, err := b.Snapshot("lab")
	if err != nil || loaded.Network != "lab" || path == "" {
		t.Fatalf("snapshot = %v, %q, %v", loaded, path, err)
	}
	_ = b.MapChecks(loaded)
}

func TestTUIUnknownModule(t *testing.T) {
	defer func(old func(context.Context, tui.Config) error) { runTUI = old }(runTUI)
	runTUI = func(context.Context, tui.Config) error { t.Fatal("TUI started"); return nil }
	if _, err := run(t, "tui", "-i", exampleInventory, "-m", "nope"); err == nil || !strings.Contains(err.Error(), "unknown module") {
		t.Errorf("err = %v", err)
	}
}

func TestPromptHookReplacesTerminal(t *testing.T) {
	o := &options{prompt: func(p string) (string, error) { return "pw:" + p, nil }}
	if got, _ := o.sshPrompt("john", "10.0.0.1:22"); got != "pw:john@10.0.0.1:22's password: " {
		t.Errorf("sshPrompt = %q", got)
	}
	if got, _ := o.secrets().Prompt("community"); got != "pw:community: " {
		t.Errorf("secrets prompt = %q", got)
	}
}
