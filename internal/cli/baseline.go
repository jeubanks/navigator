package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// errDrift signals exit code 2 when nav diff finds differences.
var errDrift = &ExitError{Code: 2}

// refLive and refLatest are the states nav diff can compare besides
// baselines and files.
const (
	refLive   = "live"
	refLatest = "latest"
)

func newBaselineCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "baseline",
		Aliases: []string{"baselines"},
		Short:   "Save what the site looks like now, to compare against later with nav diff",
		Long: `A baseline is a named record of the selected targets: their inventory
config, collected facts, check results and the site's latest saved maps.
It is saved in the current project site, so each customer's baselines
stay with that customer. nav diff <name> compares a baseline with the
targets as they are now, with the latest saved runs, or with another
baseline.`,
		Example: `  nav baseline save before-upgrade --note "pre RouterOS 7.16"
  nav baseline list
  nav baseline show before-upgrade -o yaml
  nav diff before-upgrade`,
	}

	var save struct {
		run      runFlags
		note     string
		replace  bool
		sections []string
	}
	saveCmd := &cobra.Command{
		Use:   "save <name>",
		Short: "Collect facts and run checks on the selected targets and save them as a baseline",
		Long: `Save reads the selected targets (nav collect and nav check, read-only),
and stores the results with the targets' inventory config and the latest
saved map of every network (nav discover or nav map --save makes them; the
map is not read again). --only limits what is captured.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := workspace.ValidName("baseline", name); err != nil {
				return err
			}
			sections, err := parseSections(save.sections)
			if err != nil {
				return err
			}
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			inv, targets, err := o.selectInventory(&save.run.sel)
			if err != nil {
				return err
			}
			st, failed, err := o.liveState(cmd.Context(), cmd.Flags().Changed("timeout"), save.run.sel.any(cmd), &save.run, inv, targets, sections)
			if err != nil {
				return err
			}
			b := &drift.Baseline{Name: name, Note: save.note, Project: sc.Project, Site: sc.Site, CreatedAt: time.Now().UTC().Truncate(time.Second), State: *st}
			path, err := drift.SaveBaseline(sc.BaselinesDir(), b, save.replace)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "saved baseline %s (%s) in %s: %s\n", name, sc.Label(), path, stateSummary(st))
			if failed {
				_, _ = fmt.Fprintln(o.stderr, "warning: some targets could not be read; their errors are part of the baseline")
			}
			return nil
		},
	}
	save.run.register(saveCmd)
	saveCmd.Flags().StringVar(&save.note, "note", "", "why the baseline was taken")
	saveCmd.Flags().BoolVar(&save.replace, "replace", false, "overwrite a baseline of the same name")
	saveCmd.Flags().StringSliceVar(&save.sections, "only", nil, "capture only these: config, facts, checks, map")

	list := &cobra.Command{
		Use:   "list",
		Short: "List the site's baselines",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			bs, err := drift.Baselines(sc.BaselinesDir())
			if err != nil {
				return err
			}
			type row struct {
				Name      string    `json:"name" yaml:"name"`
				CreatedAt time.Time `json:"created_at" yaml:"created_at"`
				Note      string    `json:"note,omitempty" yaml:"note,omitempty"`
				Targets   int       `json:"targets" yaml:"targets"`
				Sections  []string  `json:"sections" yaml:"sections"`
			}
			data := []row{}
			var rows [][]string
			for _, b := range bs {
				secs := sectionsOf(&b.State)
				data = append(data, row{b.Name, b.CreatedAt, b.Note, len(b.Targets), secs})
				rows = append(rows, []string{b.Name, b.CreatedAt.Local().Format("2006-01-02 15:04"), strconv.Itoa(len(b.Targets)), strings.Join(secs, ","), b.Note})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"baseline", "created", "targets", "captured", "note"},
				Body: rows,
				Data: data,
			})
		},
	}

	show := &cobra.Command{
		Use:   "show <name>",
		Short: "Show a baseline: a summary as a table, everything with -o json or yaml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			b, err := drift.LoadBaseline(drift.BaselinePath(sc.BaselinesDir(), args[0]))
			if err != nil {
				return err
			}
			if o.format != output.Table {
				return o.render(cmd.OutOrStdout(), b)
			}
			var nets []string
			for n := range b.Maps {
				nets = append(nets, n)
			}
			slices.Sort(nets)
			var names []string
			for _, t := range b.Targets {
				names = append(names, t.Name)
			}
			rows := [][]string{
				{"name", b.Name},
				{"site", (&workspace.Scope{Project: b.Project, Site: b.Site}).Label()},
				{"created", b.CreatedAt.Local().Format("2006-01-02 15:04:05")},
				{"note", dash(b.Note)},
				{"targets", dash(strings.Join(names, ", "))},
				{"facts", strconv.Itoa(len(b.Facts)) + " results"},
				{"checks", strconv.Itoa(countChecks(b.Checks)) + " checks"},
				{"maps", dash(strings.Join(nets, ", "))},
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"field", "value"}, Body: rows, Data: b})
		},
	}

	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a baseline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			if err := workspace.ValidName("baseline", args[0]); err != nil {
				return err
			}
			path := drift.BaselinePath(sc.BaselinesDir(), args[0])
			if err := os.Remove(path); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("no baseline %q in %s", args[0], sc.Label())
				}
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted baseline %s\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(saveCmd, list, show, del)
	return cmd
}

type diffFlags struct {
	run      runFlags
	baseline string
	sections []string
	ignore   []string
	all      bool
	messages bool
}

func newDiffCmd(o *options) *cobra.Command {
	df := &diffFlags{}
	cmd := &cobra.Command{
		Use:   "diff <from> [<to>]",
		Short: "Show drift: what changed between a baseline, saved runs and the targets now",
		Long: `Diff compares two states of the current project site and lists what was
added, removed or changed in the targets' inventory config, their facts,
their check results and the maps. Each of <from> and <to> is one of:

  <name>   a baseline (nav baseline save)
  live     read the targets now (nav collect and nav check, read-only)
  latest   the latest saved runs (nav collect --save, nav check --save)
           and the latest saved maps, with the inventory as it is now
  <file>   a saved baseline, run or map file

<to> defaults to live. When <from> is a baseline and <to> is live, the
baseline's targets are read again unless a selection flag is given; a
selection narrows both sides to those targets. Only what both sides
captured is compared.

Facts that change on their own (uptime, counters, usage, learned MAC and
ARP tables) are left out; --all keeps them, and --ignore or drift.ignore in the inventory leaves out
more. Exit code 2 when anything changed, so CI can fail on drift.`,
		Example: `  nav diff before-upgrade
  nav diff before-upgrade after-upgrade
  nav diff --baseline golden --only checks,map -o json
  nav diff latest live -g core
  nav diff before-upgrade --ignore 'routes*'`,
		Args: cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			from, to := df.baseline, refLive
			switch {
			case from != "" && len(args) == 2:
				return errors.New("--baseline is <from>: give at most one more state")
			case from != "" && len(args) == 1:
				to = args[0]
			case from == "" && len(args) == 0:
				return errors.New("name the state to compare from: a baseline, latest or a file (nav baseline list shows the baselines)")
			case from == "":
				from = args[0]
				if len(args) == 2 {
					to = args[1]
				}
			}
			return o.runDiff(cmd, df, from, to)
		},
	}
	df.run.register(cmd)
	f := cmd.Flags()
	f.StringVar(&df.baseline, "baseline", "", "baseline to compare from (same as the first argument)")
	f.StringSliceVar(&df.sections, "only", nil, "compare only these: config, facts, checks, map")
	f.StringSliceVar(&df.ignore, "ignore", nil, "fact key patterns to leave out (repeatable), on top of drift.ignore and the volatile ones")
	f.BoolVar(&df.all, "all", false, "keep facts that change on their own (uptime, counters, usage, MAC and ARP tables)")
	f.BoolVar(&df.messages, "messages", false, "also report check messages that changed while the status stayed the same")
	return cmd
}

func (o *options) runDiff(cmd *cobra.Command, df *diffFlags, from, to string) error {
	rep, err := o.diff(cmd.Context(), cmd.Flags().Changed("timeout"), df.run.sel.any(cmd), df, from, to)
	if err != nil {
		return err
	}
	if err := o.render(cmd.OutOrStdout(), diffTable(rep)); err != nil {
		return err
	}
	o.diffNote(rep)
	if rep.Drifted() {
		return errDrift
	}
	return nil
}

// diff compares from with to. selected says a target selection flag was
// given, so the live side reads those targets rather than from's.
func (o *options) diff(ctx context.Context, timeoutSet, selected bool, df *diffFlags, from, to string) (*drift.Report, error) {
	sections, err := parseSections(df.sections)
	if err != nil {
		return nil, err
	}
	inv, _, err := o.selectInventory(&selectFlags{})
	if err != nil && !o.liveNotNeeded(from, to) {
		return nil, err
	}
	if inv == nil {
		inv = &inventory.Inventory{}
	}
	a, aLabel, err := o.loadState(from)
	if err != nil {
		return nil, err
	}
	var b *drift.State
	var bLabel string
	if to == refLive {
		want := sections
		if len(want) == 0 {
			want = sectionsOf(a)
		} else {
			want = intersect(want, sectionsOf(a))
		}
		targets, err := o.diffTargets(selected, df, inv, a)
		if err != nil {
			return nil, err
		}
		if b, _, err = o.liveState(ctx, timeoutSet, selected, &df.run, inv, targets, want); err != nil {
			return nil, err
		}
		bLabel = "live"
	} else if b, bLabel, err = o.loadState(to); err != nil {
		return nil, err
	}
	if selected {
		// A selection narrows both sides, so targets left out are not
		// reported as removed.
		targets, err := df.run.sel.selection()
		if err != nil {
			return nil, err
		}
		picked, err := inv.Select(targets)
		if err != nil {
			return nil, err
		}
		names := map[string]bool{}
		for _, t := range picked {
			names[t.Name] = true
		}
		a, b = narrowState(a, names), narrowState(b, names)
	}
	rep := drift.Compare(a, b, drift.Options{
		Sections: sections,
		Ignore:   append(slices.Clone(inv.Drift.Ignore), df.ignore...),
		All:      df.all,
		Messages: df.messages,
	})
	rep.From, rep.To = aLabel, bLabel
	return rep, nil
}

// narrowState keeps the parts of st about the named targets. Results
// about no single target (map:<network>, ntp:<scope>) keep only their
// checks about those targets. Maps are kept whole.
func narrowState(st *drift.State, names map[string]bool) *drift.State {
	out := &drift.State{Maps: st.Maps}
	for _, t := range st.Targets {
		if names[t.Name] {
			out.Targets = append(out.Targets, t)
		}
	}
	keep := func(rs []engine.Result) []engine.Result {
		if rs == nil {
			return nil
		}
		kept := []engine.Result{}
		for _, r := range rs {
			if names[r.Target] {
				kept = append(kept, r)
				continue
			}
			var checks []module.CheckResult
			for _, c := range r.Checks {
				if names[c.Target] {
					checks = append(checks, c)
				}
			}
			if len(checks) > 0 {
				r.Checks = checks
				kept = append(kept, r)
			}
		}
		return kept
	}
	out.Facts, out.Checks = keep(st.Facts), keep(st.Checks)
	return out
}

// liveNotNeeded reports whether a diff can run without an inventory:
// neither side is live or latest.
func (o *options) liveNotNeeded(from, to string) bool {
	return from != refLive && from != refLatest && to != refLive && to != refLatest
}

func (o *options) diffNote(rep *drift.Report) {
	if o.stderr == nil {
		return
	}
	msg := fmt.Sprintf("%s → %s: %d change(s) in %s", rep.From, rep.To, len(rep.Changes), dash(strings.Join(rep.Compared, ", ")))
	if len(rep.Skipped) > 0 {
		msg += fmt.Sprintf("; not compared (one side did not capture it): %s", strings.Join(rep.Skipped, ", "))
	}
	if rep.Ignored > 0 {
		msg += fmt.Sprintf("; %d volatile or ignored fact change(s) left out (--all shows them)", rep.Ignored)
	}
	_, _ = fmt.Fprintln(o.stderr, msg)
}

func diffTable(rep *drift.Report) output.TableData {
	rows := make([][]string, 0, len(rep.Changes))
	for _, c := range rep.Changes {
		rows = append(rows, []string{c.Section, c.Target, c.Item, c.Change, dash(c.Before), dash(c.After)})
	}
	return output.TableData{Head: []string{"section", "target", "item", "change", "before", "after"}, Body: rows, Data: rep}
}

// diffTargets picks the targets to read live: the selection flags, else
// the targets of the state compared from that are still in the inventory,
// else every target.
func (o *options) diffTargets(selected bool, df *diffFlags, inv *inventory.Inventory, from *drift.State) ([]inventory.Target, error) {
	sel, err := df.run.sel.selection()
	if err != nil {
		return nil, err
	}
	if !selected {
		names := map[string]bool{}
		for _, t := range from.Targets {
			names[t.Name] = true
		}
		for _, rs := range [][]engine.Result{from.Facts, from.Checks} {
			for _, r := range rs {
				if !strings.HasPrefix(r.Target, "map:") {
					names[r.Target] = true
				}
			}
		}
		for _, t := range inv.Targets {
			if names[t.Name] {
				sel.Names = append(sel.Names, t.Name)
			}
		}
		if len(names) > 0 && len(sel.Names) == 0 {
			return nil, nil
		}
	}
	return inv.Select(sel)
}

// loadState reads a baseline, a file, or the latest saved runs.
func (o *options) loadState(ref string) (*drift.State, string, error) {
	sc, err := o.currentScope()
	if err != nil {
		return nil, "", err
	}
	switch {
	case ref == refLive:
		return nil, "", errors.New(`"live" can only be what is compared to (the second state)`)
	case ref == refLatest:
		return o.latestState(sc)
	case strings.ContainsAny(ref, `/\`) || strings.HasSuffix(ref, ".json"):
		return drift.Load(ref)
	}
	if err := workspace.ValidName("baseline", ref); err != nil {
		return nil, "", fmt.Errorf("%q is not a baseline name, live, latest or a file", ref)
	}
	b, err := drift.LoadBaseline(drift.BaselinePath(sc.BaselinesDir(), ref))
	if err != nil {
		return nil, "", fmt.Errorf("%w in %s", err, sc.Label())
	}
	return &b.State, "baseline " + b.Name, nil
}

// latestState is the latest saved collect and check runs, the latest map
// of every network and the inventory's targets now.
func (o *options) latestState(sc *workspace.Scope) (*drift.State, string, error) {
	st := &drift.State{}
	var parts []string
	for _, op := range []string{string(engine.OpCollect), string(engine.OpCheck)} {
		path, err := drift.LatestRun(sc.RunsDir(), op)
		if errors.Is(err, drift.ErrNone) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		r, err := drift.LoadRun(path)
		if err != nil {
			return nil, "", err
		}
		if op == string(engine.OpCollect) {
			st.Facts = r.State().Facts
		} else {
			st.Checks = r.State().Checks
		}
		parts = append(parts, op+" "+r.FinishedAt.Local().Format("2006-01-02 15:04"))
	}
	maps, err := o.latestMaps()
	if err != nil {
		return nil, "", err
	}
	st.Maps = maps
	if inv, err := o.loadInventory(); err == nil {
		st.Targets = resolvedTargets(inv.Targets)
	}
	if len(parts) == 0 && st.Maps == nil {
		return nil, "", fmt.Errorf("%w in %s: no saved runs or maps (nav collect --save, nav check --save, nav discover)", drift.ErrNone, sc.Label())
	}
	return st, "latest (" + dash(strings.Join(parts, ", ")) + ")", nil
}

// latestMaps loads the latest saved snapshot of every network of the
// site; nil when there are none.
func (o *options) latestMaps() (map[string]*topology.Snapshot, error) {
	st, err := o.store()
	if err != nil {
		return nil, err
	}
	nets, err := st.Networks()
	if err != nil {
		return nil, err
	}
	var out map[string]*topology.Snapshot
	for _, n := range nets {
		path, err := st.Latest(n)
		if errors.Is(err, topology.ErrNoSnapshot) {
			continue
		}
		if err != nil {
			return nil, err
		}
		s, err := topology.Load(path)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = map[string]*topology.Snapshot{}
		}
		out[n] = s
	}
	return out, nil
}

// liveState reads the targets now: config, collect, check (with the
// topology checks of the default network's latest map, as nav check does)
// and the latest saved maps, limited to sections (all when empty).
// failed reports that some target could not be read.
func (o *options) liveState(ctx context.Context, timeoutSet, selected bool, rf *runFlags, inv *inventory.Inventory, targets []inventory.Target, sections []string) (*drift.State, bool, error) {
	want := func(s string) bool { return len(sections) == 0 || slices.Contains(sections, s) }
	st := &drift.State{}
	var failed bool
	if want(drift.SectionConfig) {
		st.Targets = resolvedTargets(targets)
	}
	for _, op := range []engine.Operation{engine.OpCollect, engine.OpCheck} {
		sec := drift.SectionFacts
		if op == engine.OpCheck {
			sec = drift.SectionChecks
		}
		if !want(sec) {
			continue
		}
		var results []engine.Result
		if len(targets) > 0 {
			var err error
			if results, err = o.executeCtx(ctx, timeoutSet, rf, inv, targets, op); err != nil {
				return nil, false, err
			}
		}
		if results == nil {
			results = []engine.Result{}
		}
		if op == engine.OpCheck && len(rf.modules) == 0 {
			names := make([]string, len(targets))
			for i, t := range targets {
				names[i] = t.Name
			}
			r, err := o.mapChecksForRun("default", names, !selected)
			if err != nil {
				return nil, false, err
			}
			if r != nil {
				results = append(results, *r)
			}
		}
		if op == engine.OpCheck {
			results = append(results, o.joinChecks(results, targets, "default")...)
		}
		for _, r := range results {
			if r.Error != "" {
				failed = true
			}
		}
		if op == engine.OpCollect {
			st.Facts = results
		} else {
			st.Checks = results
		}
	}
	if want(drift.SectionMap) {
		maps, err := o.latestMaps()
		if err != nil {
			return nil, false, err
		}
		if maps == nil {
			maps = map[string]*topology.Snapshot{}
		}
		st.Maps = maps
	}
	return st, failed, nil
}

// resolvedTargets is each target as nav runs it (Parse already applied
// the access profiles and defaults), without the origins.
func resolvedTargets(targets []inventory.Target) []inventory.Target {
	out := make([]inventory.Target, 0, len(targets))
	for _, t := range targets {
		t.Origins = nil
		out = append(out, t)
	}
	return out
}

func parseSections(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "maps" || s == "topology" {
			s = drift.SectionMap
		}
		if !slices.Contains(drift.AllSections, s) {
			return nil, fmt.Errorf("unknown section %q (want %s)", s, strings.Join(drift.AllSections, ", "))
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

func sectionsOf(st *drift.State) []string {
	var out []string
	if st.Targets != nil {
		out = append(out, drift.SectionConfig)
	}
	if st.Facts != nil {
		out = append(out, drift.SectionFacts)
	}
	if st.Checks != nil {
		out = append(out, drift.SectionChecks)
	}
	if st.Maps != nil {
		out = append(out, drift.SectionMap)
	}
	return out
}

func intersect(a, b []string) []string {
	var out []string
	for _, s := range a {
		if slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

func stateSummary(st *drift.State) string {
	var parts []string
	if st.Targets != nil {
		parts = append(parts, fmt.Sprintf("%d target(s)", len(st.Targets)))
	}
	if st.Facts != nil {
		parts = append(parts, fmt.Sprintf("%d fact result(s)", len(st.Facts)))
	}
	if st.Checks != nil {
		parts = append(parts, fmt.Sprintf("%d check(s)", countChecks(st.Checks)))
	}
	if st.Maps != nil {
		parts = append(parts, fmt.Sprintf("%d map(s)", len(st.Maps)))
	}
	return dash(strings.Join(parts, ", "))
}

func countChecks(rs []engine.Result) int {
	n := 0
	for _, r := range rs {
		n += len(r.Checks)
		if r.Error != "" {
			n++
		}
	}
	return n
}

// saveRun saves a collect or check run in the site's runs directory.
func (o *options) saveRun(w io.Writer, op string, started time.Time, results []engine.Result) error {
	sc, err := o.currentScope()
	if err != nil {
		return err
	}
	r := &drift.Run{Op: op, Project: sc.Project, Site: sc.Site, StartedAt: started, FinishedAt: time.Now().UTC(), Results: results}
	path, err := drift.SaveRun(sc.RunsDir(), r)
	if err != nil {
		return fmt.Errorf("save run: %w", err)
	}
	_, _ = fmt.Fprintf(w, "saved %s\n", path)
	return nil
}

func newRunsCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "runs",
		Short: "List the saved collect and check runs of the site (nav collect --save, nav check --save)",
	}
	var op string
	list := &cobra.Command{
		Use:   "list",
		Short: "List saved runs, oldest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			paths, err := drift.Runs(sc.RunsDir(), op)
			if err != nil {
				return err
			}
			type row struct {
				Op         string    `json:"op" yaml:"op"`
				FinishedAt time.Time `json:"finished_at" yaml:"finished_at"`
				Results    int       `json:"results" yaml:"results"`
				Path       string    `json:"path" yaml:"path"`
			}
			data := []row{}
			var rows [][]string
			for _, p := range paths {
				r, err := drift.LoadRun(p)
				if err != nil {
					return err
				}
				data = append(data, row{r.Op, r.FinishedAt, len(r.Results), p})
				rows = append(rows, []string{r.Op, r.FinishedAt.Local().Format("2006-01-02 15:04:05"), strconv.Itoa(len(r.Results)), filepath.Base(p)})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"op", "finished", "results", "file"}, Body: rows, Data: data})
		},
	}
	list.Flags().StringVar(&op, "op", "", "only collect or check runs")
	cmd.AddCommand(list)
	return cmd
}
