package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/modules/kubernetes"
	"github.com/jeubanks/navigator/modules/linux"
	"github.com/jeubanks/navigator/modules/mikrotik"
	"github.com/jeubanks/navigator/pkg/module"
)

const exampleInventory = "../../examples/inventory.yaml"

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	reg := module.NewRegistry()
	for _, m := range []module.Module{linux.New(), mikrotik.New(), kubernetes.New()} {
		if err := reg.Register(m); err != nil {
			t.Fatal(err)
		}
	}
	cmd := NewRootCmd(reg)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestModulesListJSON(t *testing.T) {
	out, err := run(t, "modules", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var mods []struct {
		Name         string   `json:"name"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(out), &mods); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out)
	}
	if len(mods) != 3 || mods[0].Name != "kubernetes" || mods[1].Name != "linux" || mods[2].Name != "mikrotik" {
		t.Errorf("modules = %+v", mods)
	}
}

func TestInventoryListSelectors(t *testing.T) {
	out, err := run(t, "inventory", "list", "-i", exampleInventory, "-l", "site=dc1", "--kind", "switch")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "sw-core-1") || !strings.Contains(out, "sw-leaf-1") || strings.Contains(out, "web-1") {
		t.Errorf("unexpected table:\n%s", out)
	}

	out, err = run(t, "inv", "list", "-i", exampleInventory, "-g", "nope", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Errorf("empty selection should render [], got %q", out)
	}
}

func TestCheckStubsSkip(t *testing.T) {
	out, err := run(t, "check", "-i", exampleInventory, "-t", "sw-core-1", "-t", "k8s-prod")
	if err != nil {
		t.Fatalf("stub checks should not fail the run: %v", err)
	}
	if strings.Count(out, "skip") != 2 {
		t.Errorf("want two skipped checks:\n%s", out)
	}
}

func TestCollectStubExitsTwo(t *testing.T) {
	_, err := run(t, "collect", "-i", exampleInventory, "-t", "sw-core-1", "-o", "json")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("want exit code 2, got %v", err)
	}
}

func TestBadFlags(t *testing.T) {
	cases := [][]string{
		{"version", "-o", "xml"},
		{"inventory", "list", "-i", exampleInventory, "-t", "missing"},
		{"inventory", "list", "-i", exampleInventory, "--kind", "toaster"},
		{"check", "-i", exampleInventory, "-m", "nope"},
		{"inventory", "list", "-i", "does-not-exist.yaml"},
	}
	for _, args := range cases {
		if _, err := run(t, args...); err == nil {
			t.Errorf("%v: expected error", args)
		}
	}
}
