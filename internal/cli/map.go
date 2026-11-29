package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/drift"
	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/topology"
	"github.com/jeubanks/navigator/pkg/topology/render"
)

// Formats nav map draws itself, on top of table, json and yaml.
const (
	formatText    output.Format = "text"
	formatDOT     output.Format = "dot"
	formatMermaid output.Format = "mermaid"
	formatCSV     output.Format = "csv"
)

const mapFormats = "text,table,json,yaml,dot,mermaid,csv"

type mapFlags struct {
	run     runFlags
	root    string
	network string
	from    string
	hosts   bool
	ascii   bool
	save    bool
	rescan  bool
	// path is the snapshot file drawn, when one was loaded.
	path string
}

func (mf *mapFlags) register(cmd *cobra.Command) {
	mf.run.register(cmd)
	f := cmd.Flags()
	f.StringVar(&mf.root, "root", "", "device the tree starts from: name, target, address or MAC (default: the default gateway)")
	f.StringVar(&mf.network, "network", "default", "network name, used to file saved snapshots")
	f.StringVar(&mf.from, "from", "", `draw a saved snapshot instead of reading targets: a file, or "latest" for the network's newest`)
	f.BoolVar(&mf.hosts, "hosts", false, "list unmanaged end hosts one by one in the text and mermaid views")
	f.BoolVar(&mf.ascii, "ascii", false, "draw the tree with ASCII only (the default when output is not a terminal)")
	f.BoolVar(&mf.save, "save", false, "save the snapshot under the state directory for later --from latest")
	f.BoolVar(&mf.rescan, "rescan", false, "read the targets even when a saved snapshot exists")
}

// live reports whether the map is read from the targets: when asked to
// (--rescan, --save, a target selection or -m), or when the network has no
// saved snapshot. Otherwise nav map draws the latest snapshot, as saved by
// nav discover or nav map --save, and contacts nothing.
func (mf *mapFlags) live(cmd *cobra.Command, st topology.Store) bool {
	if mf.from != "" {
		return false
	}
	if mf.rescan || mf.save {
		return true
	}
	for _, f := range []string{"target", "group", "selector", "kind", "module", "ask-pass", "ask-become-pass"} {
		if cmd.Flags().Changed(f) {
			return true
		}
	}
	_, err := st.Latest(mf.network)
	return err != nil
}

func newMapCmd(o *options) *cobra.Command {
	mf := &mapFlags{}
	cmd := &cobra.Command{
		Use:   "map",
		Short: "Draw the network: switch-to-switch links and where hosts plug in",
		Long: `Map reads LLDP, CDP and MNDP neighbours, bridge FDB (MAC) tables, ARP,
interfaces and bonds from the selected targets (MikroTik, SNMP and Linux),
stitches them into one topology and draws it. When the network has a saved
snapshot (from nav discover or nav map --save) and no targets are named,
nav map draws that snapshot and contacts nothing; --rescan reads the
targets again. Every link says how it is
known: confirmed (both ends agree), reported (one end saw it), inferred
(a MAC learned on an edge port) or assumed (ARP only). Read-only.

Output: -o text (a tree, the default), table (links), json or yaml (the
snapshot), dot (Graphviz: nav map -o dot | dot -Tsvg > map.svg), mermaid
or csv.`,
		Example: `  nav map
  nav map -g lab --hosts
  nav map -o dot | dot -Tsvg > map.svg
  nav map -o mermaid > map.md
  nav map --save && nav map --from latest -o json
  nav map --rescan
  nav map check`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{formatsAnnotation: mapFormats},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.runMap(cmd, mf, formatText)
		},
	}
	mf.register(cmd)

	lf := &mapFlags{}
	links := &cobra.Command{
		Use:         "links",
		Short:       "List the map's links: device, port, peer, peer port, confidence",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{formatsAnnotation: mapFormats},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.runMap(cmd, lf, output.Table)
		},
	}
	lf.register(links)
	cmd.AddCommand(links, newMapCheckCmd(o), newMapDiffCmd(o))
	return cmd
}

func (o *options) runMap(cmd *cobra.Command, mf *mapFlags, def output.Format) error {
	s, failed, err := o.snapshot(cmd, mf)
	if err != nil {
		return err
	}
	f := o.format
	if !cmd.Flags().Changed("output") {
		f = def
	}
	w := cmd.OutOrStdout()
	opt := render.Options{Hosts: mf.hosts, ASCII: mf.ascii || !isTerminal(w)}
	switch f {
	case formatText:
		err = render.Text(w, s, opt)
	case output.Table:
		err = o.renderFormat(w, output.Table, output.TableData{Head: render.LinkHeaders, Body: render.LinkRows(s), Data: s})
	case output.JSON, output.YAML:
		err = o.renderFormat(w, f, s)
	case formatDOT:
		err = render.DOT(w, s)
	case formatMermaid:
		err = render.Mermaid(w, s, opt)
	case formatCSV:
		err = render.CSV(w, s)
	default:
		err = fmt.Errorf("unknown output format %q", f)
	}
	if err != nil {
		return err
	}
	if f != formatText {
		for _, warn := range s.Warnings {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", warn)
		}
	}
	if failed {
		return errChecksFailed
	}
	return nil
}

func (o *options) renderFormat(w io.Writer, f output.Format, v any) error {
	return output.Render(w, f, v)
}

// snapshot reads the selected targets' Mappers and builds the map, or
// loads a saved one. failed reports that some target could not be read.
func (o *options) snapshot(cmd *cobra.Command, mf *mapFlags) (s *topology.Snapshot, failed bool, err error) {
	st, err := o.store()
	if err != nil {
		return nil, false, err
	}
	if !mf.live(cmd, st) {
		path := mf.from
		if path == "" {
			path = "latest"
			defer func() {
				if s != nil {
					_, _ = fmt.Fprintf(o.stderr, "note: drawing the %s snapshot saved %s; --rescan reads the targets\n",
						mf.network, s.FinishedAt.Local().Format("2006-01-02 15:04"))
				}
			}()
		}
		if path == "latest" {
			if path, err = st.Latest(mf.network); err != nil {
				return nil, false, err
			}
		}
		if s, err = topology.Load(path); err != nil {
			return nil, false, err
		}
		mf.path = path
		if mf.root != "" {
			d, ok := s.Find(mf.root)
			if !ok {
				return nil, false, fmt.Errorf("root %q is not on the map", mf.root)
			}
			s.Root = d.ID
		}
		return s, false, nil
	}
	started := time.Now().UTC()
	results, targets, err := o.runEngine(cmd, &mf.run, engine.OpMap)
	if err != nil {
		return nil, false, err
	}
	obs, warns, failed := observations(results, targets)
	if len(obs) == 0 {
		if len(warns) == 0 {
			return nil, false, fmt.Errorf("no targets selected")
		}
		return nil, false, fmt.Errorf("no target could be mapped:\n  %s", strings.Join(warns, "\n  "))
	}
	s = topology.Build(obs, topology.BuildOptions{Network: mf.network, Root: mf.root, StartedAt: started, Warnings: warns})
	if mf.save {
		path, err := st.Save(s)
		if err != nil {
			return nil, false, fmt.Errorf("save snapshot: %w", err)
		}
		mf.path = path
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "saved %s\n", path)
	}
	return s, failed, nil
}

// observations gathers what the Mappers saw. warns holds read errors,
// module notes and targets no module could map; failed reports that some
// target could not be read.
func observations(results []engine.Result, targets []inventory.Target) (obs []*topology.Observations, warns []string, failed bool) {
	read := map[string]bool{}
	for _, r := range results {
		if r.Error != "" {
			failed = true
			mod := ""
			if r.Module != "" {
				mod = " (" + r.Module + ")"
			}
			warns = append(warns, fmt.Sprintf("%s%s: %s", r.Target, mod, r.Error))
			read[r.Target] = true
			continue
		}
		if r.Observations != nil {
			for _, n := range r.Observations.Notes {
				warns = append(warns, r.Target+": "+n)
			}
			obs = append(obs, r.Observations)
			read[r.Target] = true
		}
	}
	var skipped []string
	for _, t := range targets {
		if !read[t.Name] {
			skipped = append(skipped, t.Name)
		}
	}
	if len(skipped) > 0 {
		slices.Sort(skipped)
		warns = append(warns, "no module can map "+strings.Join(skipped, ", "))
	}
	return obs, warns, failed
}

// isTerminal reports whether w is a terminal, so the tree can use Unicode.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func newMapDiffCmd(o *options) *cobra.Command {
	var network string
	cmd := &cobra.Command{
		Use:   "diff [<from> [<to>]]",
		Short: "Show what changed on the map: devices and links added, removed or changed",
		Long: `Diff compares two saved snapshots of a network. With no arguments it
compares the latest snapshot with the one saved before it. <from> and <to>
are snapshot files, "latest" or "previous". Exit code 2 when the map
changed. nav diff compares maps inside baselines too.`,
		Example: `  nav map diff
  nav map diff --network lab
  nav map diff previous latest -o json`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := o.store()
			if err != nil {
				return err
			}
			refs := []string{"previous", "latest"}
			copy(refs, args)
			if len(args) == 1 {
				refs[1] = "latest"
			}
			snaps := make([]*topology.Snapshot, 2)
			for i, ref := range refs {
				path := ref
				switch ref {
				case "latest":
					if path, err = st.Latest(network); err != nil {
						return err
					}
				case "previous":
					latest, err := st.Latest(network)
					if err != nil {
						return err
					}
					l, err := topology.Load(latest)
					if err != nil {
						return err
					}
					if path, err = st.Before(network, l.FinishedAt); err != nil {
						return err
					}
				}
				if snaps[i], err = topology.Load(path); err != nil {
					return err
				}
			}
			rep := &drift.Report{
				From:     "map " + snaps[0].FinishedAt.Local().Format("2006-01-02 15:04"),
				To:       "map " + snaps[1].FinishedAt.Local().Format("2006-01-02 15:04"),
				Compared: []string{drift.SectionMap},
				Changes:  drift.CompareMaps(snaps[0], snaps[1]),
			}
			if rep.Changes == nil {
				rep.Changes = []drift.Change{}
			}
			if err := o.render(cmd.OutOrStdout(), diffTable(rep)); err != nil {
				return err
			}
			o.diffNote(rep)
			if rep.Drifted() {
				return errDrift
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&network, "network", "default", "network whose snapshots to compare")
	return cmd
}
