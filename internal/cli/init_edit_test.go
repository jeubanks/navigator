package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// hookAsker is a scriptAsker that also records every prompt and can act
// (or fail) before one is answered.
type hookAsker struct {
	*scriptAsker
	seen   map[string][]prompt
	before func(p prompt) error
}

func (h *hookAsker) ask(p prompt) (string, error) {
	if h.seen == nil {
		h.seen = map[string][]prompt{}
	}
	h.seen[p.id] = append(h.seen[p.id], p)
	if h.before != nil {
		if err := h.before(p); err != nil {
			return "", err
		}
	}
	return h.scriptAsker.ask(p)
}

// editSetup creates acme/hq with the create script and returns its
// navigator.yaml path.
func editSetup(t *testing.T, e *initEnv) string {
	t.Helper()
	e.script = e.createScript()
	e.script.answers["collect"] = "false"
	if stderr, err := e.run(t, "init"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	ws := &workspace.Workspace{Root: e.state}
	p, _ := ws.Project("acme")
	return filepath.Join(ws.SiteDir(p, "hq"), "navigator.yaml")
}

func (e *initEnv) useHook(t *testing.T, h *hookAsker) {
	t.Helper()
	e.script = h.scriptAsker
	na := newAsker
	t.Cleanup(func() { newAsker = na })
	newAsker = func(*cobra.Command, *initFlags) asker { return h }
}

// A file changed on disk while the editor was open is not overwritten.
func TestInitEditKeepsChangesMadeMeanwhile(t *testing.T) {
	e := newInitEnv(t)
	path := editSetup(t, e)
	b, _ := os.ReadFile(path)
	meanwhile := string(b) + "# added by hand while nav init --edit was open\n"
	h := &hookAsker{scriptAsker: &scriptAsker{
		answers: map[string]string{"edit.save": "true", "collect": "false"},
		queue:   map[string][]string{"edit.menu": {"remove-targets", "done"}},
		multi:   map[string][]string{"edit.remove-targets": {"dev-31"}},
	}}
	h.before = func(p prompt) error {
		if p.id == "edit.save" {
			return os.WriteFile(path, []byte(meanwhile), 0o600)
		}
		return nil
	}
	e.useHook(t, h)
	stderr, err := e.run(t, "init", "--edit")
	if err == nil || !strings.Contains(err.Error(), "changed outside the wizard") {
		t.Fatalf("err = %v\n%s", err, stderr)
	}
	if out, _ := os.ReadFile(path); string(out) != meanwhile {
		t.Errorf("file overwritten:\n%s", out)
	}
}

// Ctrl+C at "Throw the changes away?" quits; it used to go back to the
// menu, whose default then saved.
func TestInitEditAbortAtDiscardQuits(t *testing.T) {
	e := newInitEnv(t)
	path := editSetup(t, e)
	before, _ := os.ReadFile(path)
	h := &hookAsker{scriptAsker: &scriptAsker{
		answers: map[string]string{"edit.save": "true", "collect": "false"},
		queue:   map[string][]string{"edit.menu": {"remove-targets", "quit"}},
		multi:   map[string][]string{"edit.remove-targets": {"dev-31"}},
	}}
	h.before = func(p prompt) error {
		if p.id == "edit.discard" {
			return errAborted
		}
		return nil
	}
	e.useHook(t, h)
	if _, err := e.run(t, "init", "--edit"); !errors.Is(err, errAborted) {
		t.Fatalf("err = %v, want errAborted", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("saved after Ctrl+C:\n%s", after)
	}
	if len(h.seen["edit.menu"]) != 2 || len(h.seen["edit.save"]) != 0 {
		t.Errorf("asked %v", h.asked)
	}
}

// Switching an SNMP profile from v2c to v3 must not offer the community's
// keyring entry as the v3 auth password.
func TestInitEditSNMPVersionSwitch(t *testing.T) {
	e := newInitEnv(t)
	path := editSetup(t, e)
	h := &hookAsker{scriptAsker: &scriptAsker{
		answers: map[string]string{
			"edit.device": "snmp", "snmp.vars.snmp_version": "3",
			"snmp.credentials.store": "false", "snmp.vars.snmp_priv_credentials.store": "false",
			"edit.save": "true", "collect": "false",
		},
		queue: map[string][]string{"edit.menu": {"device", "done"}},
	}}
	e.useHook(t, h)
	if stderr, err := e.run(t, "init", "--edit"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	kr := h.seen["snmp.credentials.keyring"]
	if len(kr) != 1 || kr[0].value != "snmp-auth" {
		t.Fatalf("auth password keyring default %+v, want snmp-auth", kr)
	}
	if st := h.seen["snmp.credentials.store"]; len(st) != 1 || st[0].value != "true" {
		t.Errorf("store now? default %+v, want yes (nothing stored for snmp-auth)", st)
	}
	out, _ := os.ReadFile(path)
	inv, err := inventory.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if s := inv.Access["snmp"]; s.Credentials != "keyring:snmp-auth" || fmt.Sprint(s.Vars["snmp_version"]) != "3" {
		t.Errorf("snmp profile %+v", s)
	}
}

func TestAnswerText(t *testing.T) {
	for _, c := range []struct {
		k       promptKind
		in, out string
	}{
		{pPassword, " pass word \r\n", " pass word "},
		{pPassword, "s3cret\n", "s3cret"},
		{pInput, "  nav-ro \r\n", "nav-ro"},
	} {
		if got := answerText(c.k, c.in); got != c.out {
			t.Errorf("answerText(%d, %q) = %q, want %q", c.k, c.in, got, c.out)
		}
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	// A new file is 0600.
	p := filepath.Join(dir, "new", "navigator.yaml")
	if err := writeFile(p, []byte("a: 1\n")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Errorf("new file: %v %v", st.Mode(), err)
	}
	// An existing file keeps its mode, even with a temp file of an
	// earlier run left behind.
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".nav-tmp", nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(p, []byte("a: 2\n")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640", st.Mode())
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 2 {
		t.Errorf("temp files left: %v", ents)
	}
	// A symlink stays a link; the file it points at is replaced.
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(p, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := writeFile(link, []byte("a: 3\n")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("link replaced by a file: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a: 3\n" {
		t.Errorf("target = %q", b)
	}
}
