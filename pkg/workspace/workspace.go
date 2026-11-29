// Package workspace keeps customers and sites apart. A project (a
// customer or engagement) holds sites; each site has its own inventory,
// saved maps, saved runs and baselines in a directory of its own, so data
// and credential references never mix between projects.
//
// Layout under the state directory (see topology.StateDir):
//
//	context.yaml                    current project and site (nav project use)
//	scans/ runs/ baselines/         the default project: no project selected
//	projects/<project>/project.yaml
//	projects/<project>/sites/<site>/site.yaml
//	projects/<project>/sites/<site>/navigator.yaml
//	projects/<project>/sites/<site>/{scans,runs,baselines}/
//	projects/<project>/sites/<site>/known_hosts    the site's SSH host keys
//
// A project can keep its data elsewhere (project.yaml dir:), for example
// on an encrypted volume per customer; project.yaml itself stays under
// projects/ so nav can find it.
package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultSite is the site every new project starts with.
const DefaultSite = "default"

// InventoryFile is a site's inventory file name inside its directory.
const InventoryFile = "navigator.yaml"

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidName checks a project or site name: lowercase letters, digits, '-'
// and '_', starting with a letter or digit. Lowercase keeps names apart on
// case-insensitive file systems (macOS, Windows), and no dots or slashes
// keeps every name inside its own directory.
func ValidName(kind, name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid %s name %q: use lowercase letters, digits, '-' and '_' (up to 63), starting with a letter or digit", kind, name)
	}
	return nil
}

// Project is a customer or engagement.
type Project struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// Dir, when set, is where the project's sites live instead of under
	// the state directory.
	Dir string `json:"dir,omitempty" yaml:"dir,omitempty"`
	// DefaultSite is used when no site is named. Default "default".
	DefaultSite string `json:"default_site,omitempty" yaml:"default_site,omitempty"`
	// SharedKeyring lets keyring:<name> references read the shared
	// "navigator" keyring service instead of the project's own
	// "navigator/<project>". Off by default, so one customer's stored
	// passwords are never used for another's devices.
	SharedKeyring bool      `json:"shared_keyring,omitempty" yaml:"shared_keyring,omitempty"`
	Created       time.Time `json:"created" yaml:"created"`
	// Policy is what the customer allows nav to do in this project. It
	// overrides every inventory, profile and target setting.
	Policy Policy `json:"policy,omitzero" yaml:"policy,omitempty"`
}

// Policy values.
const (
	PolicyAllow = "allow"
	PolicyDeny  = "deny"
)

// Policy holds a project's limits on what nav may do.
type Policy struct {
	// CollectorPush: deny forbids copying and running nav-collector on
	// this project's targets. Empty or allow leaves it to the inventory.
	CollectorPush string `json:"collector_push,omitempty" yaml:"collector_push,omitempty"`
	// CollectorDownload: deny forbids fetching collector packs during runs
	// in this project (nav collector import still works).
	CollectorDownload string `json:"collector_download,omitempty" yaml:"collector_download,omitempty"`
}

// Validate checks the policy's values.
func (p Policy) Validate() error {
	for k, v := range map[string]string{"collector_push": p.CollectorPush, "collector_download": p.CollectorDownload} {
		switch v {
		case "", PolicyAllow, PolicyDeny:
		default:
			return fmt.Errorf("policy.%s %q: use allow or deny", k, v)
		}
	}
	return nil
}

// Site is one location or network of a project.
type Site struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	// Inventory, when set, is an inventory file kept elsewhere (a git
	// checkout, say) instead of the site's own navigator.yaml.
	Inventory string    `json:"inventory,omitempty" yaml:"inventory,omitempty"`
	Created   time.Time `json:"created" yaml:"created"`
}

// Context is the current selection saved by nav project use.
type Context struct {
	Project string `json:"project,omitempty" yaml:"project,omitempty"`
	Site    string `json:"site,omitempty" yaml:"site,omitempty"`
}

// Workspace is the state directory that holds every project.
type Workspace struct {
	Root string
}

// ErrNotFound is wrapped when a project or site does not exist.
var ErrNotFound = errors.New("not found")

func (w *Workspace) registry(project string) string {
	return filepath.Join(w.Root, "projects", project)
}

// DataDir is where the project's sites live.
func (w *Workspace) DataDir(p *Project) string {
	if p.Dir != "" {
		return p.Dir
	}
	return w.registry(p.Name)
}

// SiteDir is the directory of one site of p.
func (w *Workspace) SiteDir(p *Project, site string) string {
	return filepath.Join(w.DataDir(p), "sites", site)
}

// Projects lists the projects, by name.
func (w *Workspace) Projects() ([]Project, error) {
	entries, err := os.ReadDir(filepath.Join(w.Root, "projects"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Project
	for _, e := range entries {
		if !e.IsDir() || ValidName("project", e.Name()) != nil {
			continue
		}
		p, err := w.Project(e.Name())
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// Project reads one project.
func (w *Workspace) Project(name string) (*Project, error) {
	if err := ValidName("project", name); err != nil {
		return nil, err
	}
	var p Project
	if err := readYAML(filepath.Join(w.registry(name), "project.yaml"), &p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("project %q %w (nav project add %s creates it)", name, ErrNotFound, name)
		}
		return nil, err
	}
	p.Name = name
	if p.DefaultSite == "" {
		p.DefaultSite = DefaultSite
	}
	return &p, nil
}

// AddProject creates a project and its default site. A site inventory
// file is written only when inventory is non-empty.
func (w *Workspace) AddProject(p Project, site Site, inventory []byte) error {
	if err := ValidName("project", p.Name); err != nil {
		return err
	}
	if _, err := w.Project(p.Name); err == nil {
		return fmt.Errorf("project %q already exists", p.Name)
	}
	if p.DefaultSite == "" {
		p.DefaultSite = DefaultSite
	}
	if site.Name == "" {
		site.Name = p.DefaultSite
	}
	p.DefaultSite = site.Name
	if p.Dir != "" {
		abs, err := filepath.Abs(p.Dir)
		if err != nil {
			return err
		}
		p.Dir = abs
	}
	if p.Created.IsZero() {
		p.Created = time.Now().UTC().Truncate(time.Second)
	}
	if err := os.MkdirAll(w.registry(p.Name), 0o700); err != nil {
		return err
	}
	if err := writeYAML(filepath.Join(w.registry(p.Name), "project.yaml"), p); err != nil {
		return err
	}
	return w.AddSite(&p, site, inventory)
}

// SaveProject rewrites an existing project's settings.
func (w *Workspace) SaveProject(p *Project) error {
	if _, err := w.Project(p.Name); err != nil {
		return err
	}
	return writeYAML(filepath.Join(w.registry(p.Name), "project.yaml"), p)
}

// RemoveProject deletes a project's registry and, when it lives under the
// state directory, its data. A project with its own dir keeps that
// directory; the returned path says what is left, if anything.
func (w *Workspace) RemoveProject(name string) (left string, err error) {
	p, err := w.Project(name)
	if err != nil {
		return "", err
	}
	if p.Dir != "" {
		left = p.Dir
	}
	return left, os.RemoveAll(w.registry(name))
}

// Sites lists a project's sites.
func (w *Workspace) Sites(p *Project) ([]Site, error) {
	entries, err := os.ReadDir(filepath.Join(w.DataDir(p), "sites"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Site
	for _, e := range entries {
		if !e.IsDir() || ValidName("site", e.Name()) != nil {
			continue
		}
		s, err := w.Site(p, e.Name())
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, nil
}

// Site reads one site of p.
func (w *Workspace) Site(p *Project, name string) (*Site, error) {
	if err := ValidName("site", name); err != nil {
		return nil, err
	}
	var s Site
	if err := readYAML(filepath.Join(w.SiteDir(p, name), "site.yaml"), &s); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("site %q of project %q %w (nav site add %s --project %s creates it)", name, p.Name, ErrNotFound, name, p.Name)
		}
		return nil, err
	}
	s.Name = name
	return &s, nil
}

// AddSite creates a site under p. inventory, when non-empty, becomes the
// site's navigator.yaml; it is ignored when the site points at an
// inventory elsewhere.
func (w *Workspace) AddSite(p *Project, s Site, inventory []byte) error {
	if err := ValidName("site", s.Name); err != nil {
		return err
	}
	if _, err := w.Site(p, s.Name); err == nil {
		return fmt.Errorf("site %q of project %q already exists", s.Name, p.Name)
	}
	if s.Inventory != "" {
		abs, err := filepath.Abs(s.Inventory)
		if err != nil {
			return err
		}
		s.Inventory = abs
	}
	if s.Created.IsZero() {
		s.Created = time.Now().UTC().Truncate(time.Second)
	}
	dir := w.SiteDir(p, s.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if s.Inventory == "" && len(inventory) > 0 {
		inv := filepath.Join(dir, InventoryFile)
		if _, err := os.Stat(inv); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(inv, inventory, 0o600); err != nil {
				return err
			}
		}
	}
	return writeYAML(filepath.Join(dir, "site.yaml"), s)
}

// RemoveSite deletes a site and everything saved in it. The project's
// default site cannot be removed.
func (w *Workspace) RemoveSite(p *Project, name string) error {
	if _, err := w.Site(p, name); err != nil {
		return err
	}
	if name == p.DefaultSite {
		return fmt.Errorf("site %q is project %q's default site; set another with nav site default <site> first", name, p.Name)
	}
	return os.RemoveAll(w.SiteDir(p, name))
}

// Context reads the saved current project and site. None saved is the
// zero Context.
func (w *Workspace) Context() (Context, error) {
	var c Context
	err := readYAML(filepath.Join(w.Root, "context.yaml"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return Context{}, nil
	}
	return c, err
}

// SetContext saves c as the current selection; the zero Context clears it.
func (w *Workspace) SetContext(c Context) error {
	path := filepath.Join(w.Root, "context.yaml")
	if c.Project == "" {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(w.Root, 0o700); err != nil {
		return err
	}
	return writeYAML(path, c)
}

// Source says where a selection came from.
type Source string

// Selection sources, strongest first.
const (
	SourceFlag    Source = "flag"
	SourceEnv     Source = "env"
	SourceContext Source = "context"
	SourceNone    Source = ""
)

// Scope is the resolved place a run reads its inventory from and saves
// its data to.
type Scope struct {
	// Project and Site are empty for the default project.
	Project string `json:"project,omitempty" yaml:"project,omitempty"`
	Site    string `json:"site,omitempty" yaml:"site,omitempty"`
	// Source says how the project was chosen.
	Source Source `json:"source,omitempty" yaml:"source,omitempty"`
	// DataDir holds scans/, runs/ and baselines/.
	DataDir string `json:"data_dir" yaml:"data_dir"`
	// Inventory is the site's inventory file; empty for the default
	// project (./navigator.yaml or -i).
	Inventory string `json:"inventory,omitempty" yaml:"inventory,omitempty"`
	// KeyringService is the OS keyring service keyring:<name> reads.
	KeyringService string `json:"keyring_service" yaml:"keyring_service"`
}

// Default reports whether s is the default project.
func (s *Scope) Default() bool { return s.Project == "" }

// Label is "project/site", or "default" for the default project.
func (s *Scope) Label() string {
	if s.Default() {
		return "default"
	}
	return s.Project + "/" + s.Site
}

// ScansDir holds the scope's saved maps.
func (s *Scope) ScansDir() string { return filepath.Join(s.DataDir, "scans") }

// RunsDir holds the scope's saved collect and check runs.
func (s *Scope) RunsDir() string { return filepath.Join(s.DataDir, "runs") }

// KnownHostsFile is the site's own SSH known_hosts file, so two sites
// that reuse the same private addresses never vouch for each other's host
// keys. Empty for the default project, which uses ~/.ssh/known_hosts.
func (s *Scope) KnownHostsFile() string {
	if s.Default() {
		return ""
	}
	return filepath.Join(s.DataDir, "known_hosts")
}

// BaselinesDir holds the scope's baselines.
func (s *Scope) BaselinesDir() string { return filepath.Join(s.DataDir, "baselines") }

// KeyringBase is the keyring service of the default project.
const KeyringBase = "navigator"

// Resolve turns a selection into a scope. An empty project is the default
// project, which keeps nav's single-inventory behaviour: its data lives
// directly under the state directory. A site with no project is an error.
func (w *Workspace) Resolve(project, site string, src Source) (*Scope, error) {
	if project == "" {
		if site != "" {
			return nil, fmt.Errorf("site %q given without a project; pass --project too, or select one with nav project use", site)
		}
		return &Scope{DataDir: w.Root, KeyringService: KeyringBase}, nil
	}
	p, err := w.Project(project)
	if err != nil {
		return nil, err
	}
	if site == "" {
		site = p.DefaultSite
	}
	s, err := w.Site(p, site)
	if err != nil {
		return nil, err
	}
	dir := w.SiteDir(p, s.Name)
	inv := s.Inventory
	if inv == "" {
		inv = filepath.Join(dir, InventoryFile)
	}
	ks := KeyringBase + "/" + p.Name
	if p.SharedKeyring {
		ks = KeyringBase
	}
	return &Scope{Project: p.Name, Site: s.Name, Source: src, DataDir: dir, Inventory: inv, KeyringService: ks}, nil
}

// Select resolves the project and site from, strongest first, the flags,
// the NAVIGATOR_PROJECT and NAVIGATOR_SITE environment variables and the
// saved context. A site flag or variable alone applies to the project
// chosen by the next source down.
func (w *Workspace) Select(flagProject, flagSite string) (*Scope, error) {
	project, site, src := flagProject, flagSite, SourceFlag
	if project == "" {
		if e := os.Getenv("NAVIGATOR_PROJECT"); e != "" {
			project, src = e, SourceEnv
		}
	}
	if site == "" {
		site = os.Getenv("NAVIGATOR_SITE")
	}
	if project == "" {
		c, err := w.Context()
		if err != nil {
			return nil, fmt.Errorf("read current project: %w", err)
		}
		project, src = c.Project, SourceContext
		if site == "" {
			site = c.Site
		}
	}
	if project == "" {
		src = SourceNone
	}
	return w.Resolve(project, site, src)
}

func readYAML(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeYAML(path string, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Names returns the names of items, sorted.
func Names[T any](items []T, name func(T) string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = name(it)
	}
	slices.Sort(out)
	return out
}

// Contains reports whether path is inside dir (or is dir).
func Contains(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
