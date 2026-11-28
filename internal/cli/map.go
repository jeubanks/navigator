package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/engine"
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
}

func newMapCmd(o *options) *cobra.Command {
	mf := &mapFlags{}
	cmd := &cobra.Command{
		Use:   "map",
		Short: "Draw the network: switch-to-switch links and where hosts plug in",
		Long: `Map reads LLDP, CDP and MNDP neighbours, bridge FDB (MAC) tables, ARP,
interfaces and bonds from the selected targets (MikroTik, SNMP and Linux),
stitches them into one topology and draws it. Every link says how it is
known: confirmed (both ends agree), reported (one end saw it), inferred
(a MAC learned on an edge port) or assumed (ARP only). Read-only.

Output: -o text (a tree, the default), table (links), json or yaml (the
snapshot), dot (Graphviz: nav map -o dot | dot -Tsvg > map.svg), mermaid
or csv.`,
		Example: `  nav map
  nav map -g lab --hosts
  nav map -o dot | dot -Tsvg > map.svg
  nav map -o mermaid > map.md
  nav map --save && nav map --from latest -o json`,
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
	cmd.AddCommand(links)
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
	if mf.from != "" {
		path := mf.from
		if path == "latest" {
			if path, err = topology.Latest(mf.network); err != nil {
				return nil, false, err
			}
		}
		if s, err = topology.Load(path); err != nil {
			return nil, false, err
		}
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
	var obs []*topology.Observations
	var warns []string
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
	if len(obs) == 0 {
		if len(warns) == 0 {
			return nil, false, fmt.Errorf("no targets selected")
		}
		return nil, false, fmt.Errorf("no target could be mapped:\n  %s", strings.Join(warns, "\n  "))
	}
	s = topology.Build(obs, topology.BuildOptions{Network: mf.network, Root: mf.root, StartedAt: started, Warnings: warns})
	if mf.save {
		path, err := topology.Save(s)
		if err != nil {
			return nil, false, fmt.Errorf("save snapshot: %w", err)
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "saved %s\n", path)
	}
	return s, failed, nil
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
