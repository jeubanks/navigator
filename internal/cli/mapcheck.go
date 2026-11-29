package cli

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/topology"
)

func newMapCheckCmd(o *options) *cobra.Command {
	mf := &mapFlags{}
	var newDevices bool
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Run the topology checks on the map: loops, VLAN, MTU, speed and duplex mismatches, one-sided neighbours, LAGs",
		Long: `Check looks across links rather than at one device: it fails on layer 2
loops that spanning tree does not block (a device hearing itself, its own
MAC learned on a port, or a ring of links with no blocking port), on native
VLAN, tagged VLAN, speed, duplex and MTU mismatches between the two ends of
a link, and warns about one-sided neighbours and incomplete LAGs. A value
not known on both ends is never reported. --new-devices also warns about
devices that the previous saved snapshot did not have.

Like nav map it checks the latest saved snapshot when there is one and no
targets are named, else reads the targets. nav check runs the same checks
on the latest snapshot. Exit code 2 when a check fails.`,
		Example: `  nav map check
  nav map check --rescan --new-devices
  nav map check --from latest -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var prev *topology.Snapshot
			s, failed, err := o.snapshot(cmd, mf)
			if err != nil {
				return err
			}
			if newDevices {
				prev, err = o.previousSnapshot(mf, s)
				if errors.Is(err, topology.ErrNoSnapshot) {
					_, _ = fmt.Fprintf(o.stderr, "note: no earlier snapshot of %s to compare with; topology.new-device skipped\n", mf.network)
				} else if err != nil {
					return err
				}
			}
			checks := topologyChecks(s, prev)
			for _, w := range s.Warnings {
				_, _ = fmt.Fprintf(o.stderr, "warning: %s\n", w)
			}
			res := []engine.Result{{Target: "map:" + s.Network, Module: "topology", Checks: checks}}
			if err := o.render(cmd.OutOrStdout(), checkTable(res)); err != nil {
				return err
			}
			if failed || engine.Failed(res) {
				return errChecksFailed
			}
			return nil
		},
	}
	mf.register(cmd)
	cmd.Flags().BoolVar(&newDevices, "new-devices", false, "warn about devices the previous saved snapshot did not have")
	return cmd
}

// previousSnapshot is the snapshot saved before s: the one before the file
// drawn, or the latest when s was read live and not saved.
func (o *options) previousSnapshot(mf *mapFlags, s *topology.Snapshot) (*topology.Snapshot, error) {
	st, err := o.store()
	if err != nil {
		return nil, err
	}
	var path string
	if mf.path != "" {
		path, err = st.Before(s.Network, s.FinishedAt)
	} else {
		path, err = st.Latest(s.Network)
	}
	if err != nil {
		return nil, err
	}
	return topology.Load(path)
}

// topologyChecks runs the topology checks and returns them as check
// results, target set to the device each is about.
func topologyChecks(s *topology.Snapshot, prev *topology.Snapshot) []module.CheckResult {
	var out []module.CheckResult
	for _, f := range topology.Check(s, topology.CheckOptions{Previous: prev}) {
		target := f.Device
		if target == "" {
			target = "map:" + s.Network
		}
		out = append(out, module.CheckResult{
			ID: f.ID, Module: "topology", Target: target, Status: module.Status(f.Status),
			Message: f.Message, Details: f.Details,
		})
	}
	return out
}

// mapChecksForRun adds topology checks from the network's latest snapshot
// to a nav check run. With a target selection only findings about the
// selected targets are kept.
func (o *options) mapChecksForRun(network string, selected []string, all bool) (*engine.Result, error) {
	st, err := o.store()
	if err != nil {
		return nil, err
	}
	path, err := st.Latest(network)
	if errors.Is(err, topology.ErrNoSnapshot) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := topology.Load(path)
	if err != nil {
		return nil, err
	}
	var keep []module.CheckResult
	for _, c := range topologyChecks(s, nil) {
		if all || slices.Contains(selected, c.Target) {
			keep = append(keep, c)
		}
	}
	if len(keep) == 0 {
		return nil, nil
	}
	_, _ = fmt.Fprintf(o.stderr, "note: topology checks use the %s snapshot saved %s (nav discover refreshes it)\n",
		network, s.FinishedAt.Local().Format("2006-01-02 15:04"))
	return &engine.Result{Target: "map:" + network, Module: "topology", Checks: keep}, nil
}
