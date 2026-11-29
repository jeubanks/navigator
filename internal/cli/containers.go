package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/engine"
	"github.com/jeubanks/navigator/pkg/output"
)

func newContainerCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "container",
		Short: "Container helpers: the images running on targets, for vulnerability scanners",
	}
	cmd.AddCommand(newContainerImagesCmd(o))
	return cmd
}

// imageRow is one image in use on one target.
type imageRow struct {
	Target     string   `json:"target"`
	Runtime    string   `json:"runtime"`
	Image      string   `json:"image"`
	ImageID    string   `json:"image_id"`
	Digests    []string `json:"digests,omitempty"`
	Containers []string `json:"containers"`
}

func newContainerImagesCmd(o *options) *cobra.Command {
	rf := &runFlags{}
	var refs bool
	cmd := &cobra.Command{
		Use:   "images",
		Short: "List the images containers run, with their digests",
		Long: `Images reads the container module from the selected targets and lists each
image a container runs, with its repo digests. nav does not scan images
itself: feed the list to a scanner on this machine, then point
container_cve_reports at the scanner's JSON reports so container.image-cves
reports what was found on each host.`,
		Example: `  nav container images
  nav container images --refs | xargs -n1 trivy image --format json --quiet --output-dir ...`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rf.modules = []string{"container"}
			results, _, err := o.runEngine(cmd, rf, engine.OpCollect)
			if err != nil {
				return err
			}
			rows := imagesInUse(results)
			if refs {
				seen := map[string]bool{}
				for _, r := range rows {
					ref := r.Image
					if len(r.Digests) > 0 {
						ref = r.Digests[0]
					}
					if !seen[ref] {
						seen[ref] = true
						if _, err := fmt.Fprintln(cmd.OutOrStdout(), ref); err != nil {
							return err
						}
					}
				}
				return nil
			}
			var body [][]string
			for _, r := range rows {
				body = append(body, []string{r.Target, r.Runtime, r.Image, r.ImageID, strings.Join(r.Digests, " "), strings.Join(r.Containers, ", ")})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"target", "runtime", "image", "id", "digests", "containers"}, Body: body, Data: rows})
		},
	}
	rf.sel.register(cmd)
	cmd.Flags().BoolVarP(&rf.ask, "ask-pass", "k", false, "prompt for SSH passwords and use password auth for every selected SSH target")
	cmd.Flags().BoolVarP(&rf.askBecome, "ask-become-pass", "K", false, "prompt for sudo passwords for every selected SSH target, and let modules use sudo")
	cmd.Flags().BoolVar(&refs, "refs", false, "print one image reference per line (by digest when known), for a scanner")
	return cmd
}

// imagesInUse pulls the images containers use out of container facts.
func imagesInUse(results []engine.Result) []imageRow {
	var rows []imageRow
	for _, r := range results {
		if r.Facts == nil || r.Module != "container" {
			continue
		}
		cs, _ := r.Facts.Data["containers"].(map[string]any)
		ims, _ := r.Facts.Data["images"].(map[string]any)
		for rt, list := range cs {
			byID := map[string]map[string]any{}
			if l, ok := ims[rt].([]any); ok {
				for _, x := range l {
					if m, ok := x.(map[string]any); ok {
						byID[fmt.Sprint(m["id"])] = m
					}
				}
			}
			use := map[string]*imageRow{}
			l, _ := list.([]any)
			for _, x := range l {
				c, _ := x.(map[string]any)
				id := fmt.Sprint(c["image_id"])
				row := use[id]
				if row == nil {
					row = &imageRow{Target: r.Target, Runtime: rt, Image: fmt.Sprint(c["image"]), ImageID: id}
					if im := byID[id]; im != nil {
						row.Digests = append(row.Digests, asStrings(im["digests"])...)
					}
					use[id] = row
				}
				row.Containers = append(row.Containers, fmt.Sprint(c["name"]))
			}
			for _, row := range use {
				rows = append(rows, *row)
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Target != rows[j].Target {
			return rows[i].Target < rows[j].Target
		}
		if rows[i].Runtime != rows[j].Runtime {
			return rows[i].Runtime < rows[j].Runtime
		}
		return rows[i].Image < rows[j].Image
	})
	return rows
}

func asStrings(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	return out
}
