package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectPolicyDeniesCollector(t *testing.T) {
	state := isolate(t)
	inv, err := filepath.Abs(exampleInventory)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if out, err := run(t, "project", "add", "acme", "--import", inv, "--use"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	load := func() map[string]any {
		t.Helper()
		o := &options{stderr: io.Discard}
		got, err := o.loadInventory()
		if err != nil {
			t.Fatal(err)
		}
		return got.Targets[0].Vars
	}
	if v := load()["collector_policy"]; v != nil {
		t.Errorf("no policy set, got collector_policy %v", v)
	}
	pf := filepath.Join(state, "projects", "acme", "project.yaml")
	b, err := os.ReadFile(pf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pf, append(b, []byte("policy:\n  collector_push: deny\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := load()["collector_policy"]; v != "deny" {
		t.Errorf("collector_policy = %v, want deny", v)
	}
	if err := os.WriteFile(pf, append(b, []byte("policy:\n  collector_push: maybe\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	o := &options{stderr: io.Discard}
	if _, err := o.loadInventory(); err == nil || !strings.Contains(err.Error(), "use allow or deny") {
		t.Errorf("bad policy: %v", err)
	}
}
