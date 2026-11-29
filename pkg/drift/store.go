// Package drift saves what nav saw (collect and check runs, baselines) and
// compares any two of them: facts, check results, maps and inventory
// config. Files live in a project site's runs/ and baselines/ directories
// (see pkg/workspace), so comparisons never cross projects.
package drift

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/topology"
)

// Schemas version the saved files.
const (
	RunSchema      = "nav.run/v1"
	BaselineSchema = "nav.baseline/v1"
)

// State is what nav knew at one time. A nil section was not captured and
// is never compared; an empty one was captured and is (JSON keeps the
// difference: null against [] or {}).
type State struct {
	// Targets is the inventory config of the targets, as resolved.
	Targets []inventory.Target `json:"targets" yaml:"targets"`
	// Facts are collect results.
	Facts []engine.Result `json:"facts" yaml:"facts"`
	// Checks are check results.
	Checks []engine.Result `json:"checks" yaml:"checks"`
	// Maps are topology snapshots by network.
	Maps map[string]*topology.Snapshot `json:"maps" yaml:"maps"`
}

// Baseline is a named State to compare against later.
type Baseline struct {
	Schema    string    `json:"schema" yaml:"schema"`
	Name      string    `json:"name" yaml:"name"`
	Note      string    `json:"note,omitempty" yaml:"note,omitempty"`
	Project   string    `json:"project,omitempty" yaml:"project,omitempty"`
	Site      string    `json:"site,omitempty" yaml:"site,omitempty"`
	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
	State     `yaml:",inline"`
}

// Run is one saved nav collect or nav check.
type Run struct {
	Schema     string          `json:"schema" yaml:"schema"`
	Op         string          `json:"op" yaml:"op"`
	Project    string          `json:"project,omitempty" yaml:"project,omitempty"`
	Site       string          `json:"site,omitempty" yaml:"site,omitempty"`
	StartedAt  time.Time       `json:"started_at" yaml:"started_at"`
	FinishedAt time.Time       `json:"finished_at" yaml:"finished_at"`
	Results    []engine.Result `json:"results" yaml:"results"`
}

const stampLayout = "20060102T150405Z"

// SaveRun writes r to dir/<time>-<op>.json and returns the path.
func SaveRun(dir string, r *Run) (string, error) {
	r.Schema = RunSchema
	name := r.FinishedAt.UTC().Format(stampLayout) + "-" + r.Op + ".json"
	return writeJSON(filepath.Join(dir, name), r)
}

// ErrNone is wrapped when there is no saved run or baseline.
var ErrNone = errors.New("nothing saved")

// Runs lists the saved runs of op in dir ("" for every op), oldest first.
func Runs(dir, op string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".json") {
			continue
		}
		if op != "" && !strings.HasSuffix(n, "-"+op+".json") {
			continue
		}
		out = append(out, filepath.Join(dir, n))
	}
	slices.Sort(out)
	return out, nil
}

// LatestRun returns the newest saved run of op in dir.
func LatestRun(dir, op string) (string, error) {
	runs, err := Runs(dir, op)
	if err != nil {
		return "", err
	}
	if len(runs) == 0 {
		return "", fmt.Errorf("%w: no saved %s run (nav %s --save saves one)", ErrNone, op, op)
	}
	return runs[len(runs)-1], nil
}

// LoadRun reads a saved run.
func LoadRun(path string) (*Run, error) {
	var r Run
	if err := readJSON(path, &r); err != nil {
		return nil, err
	}
	if r.Schema != RunSchema {
		return nil, fmt.Errorf("%s: schema %q, want %q", path, r.Schema, RunSchema)
	}
	return &r, nil
}

// BaselinePath is where baseline name lives in dir.
func BaselinePath(dir, name string) string {
	return filepath.Join(dir, name+".json")
}

// SaveBaseline writes b to dir/<name>.json. It refuses to replace an
// existing baseline unless replace is set.
func SaveBaseline(dir string, b *Baseline, replace bool) (string, error) {
	b.Schema = BaselineSchema
	path := BaselinePath(dir, b.Name)
	if _, err := os.Stat(path); err == nil && !replace {
		return "", fmt.Errorf("baseline %q already exists (--replace overwrites it)", b.Name)
	}
	return writeJSON(path, b)
}

// LoadBaseline reads a baseline file.
func LoadBaseline(path string) (*Baseline, error) {
	var b Baseline
	if err := readJSON(path, &b); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: baseline %q (nav baseline list shows the saved ones)", ErrNone, strings.TrimSuffix(filepath.Base(path), ".json"))
		}
		return nil, err
	}
	if b.Schema != BaselineSchema {
		return nil, fmt.Errorf("%s: schema %q, want %q", path, b.Schema, BaselineSchema)
	}
	return &b, nil
}

// Baselines lists the baselines in dir, oldest first.
func Baselines(dir string) ([]*Baseline, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Baseline
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := LoadBaseline(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b *Baseline) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// Load reads any saved file as a State: a baseline, a run or a topology
// snapshot. label names it in reports.
func Load(path string) (st *State, label string, err error) {
	var head struct {
		Schema string `json:"schema"`
		Name   string `json:"name"`
	}
	if err := readJSON(path, &head); err != nil {
		return nil, "", err
	}
	switch head.Schema {
	case BaselineSchema:
		b, err := LoadBaseline(path)
		if err != nil {
			return nil, "", err
		}
		return &b.State, "baseline " + b.Name, nil
	case RunSchema:
		r, err := LoadRun(path)
		if err != nil {
			return nil, "", err
		}
		return r.State(), r.Op + " run " + r.FinishedAt.Local().Format("2006-01-02 15:04"), nil
	case topology.Schema:
		s, err := topology.Load(path)
		if err != nil {
			return nil, "", err
		}
		return &State{Maps: map[string]*topology.Snapshot{networkName(s): s}}, "map " + s.FinishedAt.Local().Format("2006-01-02 15:04"), nil
	default:
		return nil, "", fmt.Errorf("%s: not a nav baseline, run or map (schema %q)", path, head.Schema)
	}
}

// State is the run as a State with only its own section.
func (r *Run) State() *State {
	res := r.Results
	if res == nil {
		res = []engine.Result{}
	}
	if r.Op == string(engine.OpCheck) {
		return &State{Checks: res}
	}
	return &State{Facts: res}
}

func networkName(s *topology.Snapshot) string {
	if s.Network == "" {
		return "default"
	}
	return s.Network
}

func writeJSON(path string, v any) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
