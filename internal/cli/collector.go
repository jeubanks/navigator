package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/builds"
	"github.com/jeubanks/navigator/pkg/output"
)

func newCollectorCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "collector",
		Short: "Show the nav-collector builds nav can push to Linux targets",
		Long: `nav-collector is the short-lived helper nav copies to a Linux target, runs
once and removes (collector_push: true; see docs/remote-collector.md).
nav built with make build (and release builds) carries it for linux amd64
and arm64; hosts on other CPUs are read over plain SSH only.`,
		Annotations: map[string]string{noScopeAnnotation: "true"},
	}
	cmd.AddCommand(newCollectorListCmd(o), newCollectorVerifyCmd())
	return cmd
}

func newCollectorListCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the collector builds embedded in this nav",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type row struct {
				Version, Arch string
				Size          int64
				SHA256        string
			}
			var rows [][]string
			var data []row
			m, _, ok := builds.Embedded()
			if !ok {
				rows = append(rows, []string{"-", "-", "-", "none: built without collectors (make build embeds them)"})
			}
			archs := make([]string, 0, len(m.Files))
			for a := range m.Files {
				archs = append(archs, a)
			}
			sort.Strings(archs)
			for _, a := range archs {
				f := m.Files[a]
				data = append(data, row{m.Version, a, f.Size, f.SHA256})
				rows = append(rows, []string{m.Version, "linux/" + a, fmt.Sprintf("%.1f MB", float64(f.Size)/1e6), f.SHA256})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"version", "platform", "size", "sha256"}, Body: rows, Data: data})
		},
	}
}

func newCollectorVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check the embedded builds against their manifest",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, _, ok := builds.Embedded()
			if !ok {
				return errors.New("this nav was built without collectors (make build embeds them)")
			}
			var failed []string
			for a := range m.Files {
				if _, err := collector.Lookup(a, ""); err != nil {
					failed = append(failed, "linux/"+a+": "+err.Error())
				}
			}
			if len(failed) > 0 {
				return errors.New(strings.Join(failed, "\n"))
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "%d embedded builds match their manifest\n", len(m.Files))
			return err
		},
	}
}
