package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProjectsAndSites(t *testing.T) {
	t.Setenv("NAVIGATOR_PROJECT", "")
	t.Setenv("NAVIGATOR_SITE", "")
	w := &Workspace{Root: t.TempDir()}

	// No project: the default project keeps data at the root.
	sc, err := w.Select("", "")
	if err != nil || !sc.Default() || sc.DataDir != w.Root || sc.KeyringService != "navigator" || sc.Inventory != "" {
		t.Fatalf("default scope = %+v, %v", sc, err)
	}
	if _, err := w.Select("", "hq"); err == nil {
		t.Error("site without project succeeded")
	}

	if err := w.AddProject(Project{Name: "acme"}, Site{}, []byte("targets: []\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.AddProject(Project{Name: "acme"}, Site{}, nil); err == nil {
		t.Error("duplicate project succeeded")
	}
	p, err := w.Project("acme")
	if err != nil || p.DefaultSite != DefaultSite {
		t.Fatalf("project = %+v, %v", p, err)
	}
	if err := w.AddSite(p, Site{Name: "hq"}, nil); err != nil {
		t.Fatal(err)
	}
	sc, err = w.Select("acme", "")
	if err != nil || sc.Site != DefaultSite || sc.Source != SourceFlag || sc.KeyringService != "navigator/acme" {
		t.Fatalf("acme scope = %+v, %v", sc, err)
	}
	if _, err := os.Stat(sc.Inventory); err != nil {
		t.Errorf("default site inventory: %v", err)
	}
	if !filepath.IsAbs(sc.DataDir) || filepath.Base(sc.DataDir) != DefaultSite {
		t.Errorf("data dir = %s", sc.DataDir)
	}

	// The saved context, then env, then flags.
	if err := w.SetContext(Context{Project: "acme", Site: "hq"}); err != nil {
		t.Fatal(err)
	}
	if sc, _ = w.Select("", ""); sc.Label() != "acme/hq" || sc.Source != SourceContext {
		t.Errorf("context scope = %+v", sc)
	}
	if err := w.AddProject(Project{Name: "globex", SharedKeyring: true}, Site{Name: "main"}, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAVIGATOR_PROJECT", "globex")
	if sc, _ = w.Select("", ""); sc.Label() != "globex/main" || sc.Source != SourceEnv || sc.KeyringService != "navigator" {
		t.Errorf("env scope = %+v", sc)
	}
	if sc, _ = w.Select("acme", "hq"); sc.Label() != "acme/hq" {
		t.Errorf("flag scope = %+v", sc)
	}
	if _, err := w.Select("nope", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing project: %v", err)
	}
	if _, err := w.Select("acme", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing site: %v", err)
	}

	// Sites stay apart.
	a, _ := w.Resolve("acme", "hq", SourceFlag)
	b, _ := w.Resolve("acme", "default", SourceFlag)
	g, _ := w.Resolve("globex", "", SourceFlag)
	if a.DataDir == b.DataDir || a.DataDir == g.DataDir || Contains(a.DataDir, g.DataDir) {
		t.Errorf("scopes share data: %s %s %s", a.DataDir, b.DataDir, g.DataDir)
	}

	if err := w.RemoveSite(p, DefaultSite); err == nil {
		t.Error("removed the default site")
	}
	if err := w.RemoveSite(p, "hq"); err != nil {
		t.Fatal(err)
	}
	if left, err := w.RemoveProject("acme"); err != nil || left != "" {
		t.Fatalf("remove = %q, %v", left, err)
	}
	ps, err := w.Projects()
	if err != nil || len(ps) != 1 || ps[0].Name != "globex" {
		t.Errorf("projects = %+v, %v", ps, err)
	}
}

func TestProjectDir(t *testing.T) {
	w := &Workspace{Root: t.TempDir()}
	ext := t.TempDir()
	if err := w.AddProject(Project{Name: "acme", Dir: ext}, Site{Name: "hq"}, nil); err != nil {
		t.Fatal(err)
	}
	sc, err := w.Resolve("acme", "", SourceFlag)
	if err != nil || !Contains(ext, sc.DataDir) {
		t.Fatalf("scope = %+v, %v", sc, err)
	}
	if left, err := w.RemoveProject("acme"); err != nil || left != ext {
		t.Errorf("remove = %q, %v", left, err)
	}
	if _, err := os.Stat(filepath.Join(ext, "sites", "hq")); err != nil {
		t.Errorf("external data was deleted: %v", err)
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"acme", "a", "site-2", "dc_1", "9lives"} {
		if err := ValidName("project", ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Acme", "../x", "a/b", ".hidden", "a.b", "-x", `a\b`} {
		if err := ValidName("project", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
