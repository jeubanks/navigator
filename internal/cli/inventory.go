package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/output"
)

// targetValue is a resolved field of a target for nav inventory show.
type targetValue struct {
	Target string `json:"target" yaml:"target"`
	Field  string `json:"field" yaml:"field"`
	Value  any    `json:"value" yaml:"value"`
	From   string `json:"from" yaml:"from"`
}

// resolvedValues lists t's login and module settings with where each came
// from, in a fixed order.
func resolvedValues(t inventory.Target) []targetValue {
	var out []targetValue
	add := func(field string, v any, empty bool) {
		if empty {
			return
		}
		out = append(out, targetValue{Target: t.Name, Field: field, Value: v, From: originOf(t, field)})
	}
	add("kind", string(t.Kind), false)
	add("platform", t.Platform, t.Platform == "")
	add("address", t.Address, t.Address == "")
	add("transport", t.Transport, t.Transport == "")
	add("port", t.Port, t.Port == 0)
	add("user", t.User, t.User == "")
	add("credentials", t.Credentials, t.Credentials == "")
	add("become_credentials", t.BecomeCredentials, t.BecomeCredentials == "")
	add("timeout", t.Timeout.String(), t.Timeout == 0)
	add("kubeconfig", t.Kubeconfig, t.Kubeconfig == "")
	add("context", t.Context, t.Context == "")
	add("access", strings.Join(t.Access, ", "), len(t.Access) == 0)
	for _, k := range slices.Sorted(maps.Keys(t.Vars)) {
		out = append(out, targetValue{Target: t.Name, Field: "vars." + k, Value: t.Vars[k], From: originOf(t, "vars."+k)})
	}
	return out
}

// originOf says where a resolved field came from.
func originOf(t inventory.Target, field string) string {
	if o := t.Origins[field]; o != "" {
		return o
	}
	return inventory.OriginTarget
}

func newInventoryShowCmd(o *options) *cobra.Command {
	sf := &selectFlags{}
	cmd := &cobra.Command{
		Use:   "show [target...]",
		Short: "Show targets as nav uses them, and where each value comes from",
		Long: `Show prints each selected target's effective settings: transport, port,
user, credential references, sudo, timeout and module vars, after access
profiles and defaults are applied, with the source of every value
(target, an access profile and why it matched, or defaults). Secrets are
never shown, only their references.`,
		Example: `  nav inventory show web-1
  nav inventory show -g core
  nav inventory show -o json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			sf.targets = append(sf.targets, args...)
			targets, err := o.selectTargets(sf)
			if err != nil {
				return err
			}
			var rows [][]string
			data := []targetValue{}
			for _, t := range targets {
				for _, v := range resolvedValues(t) {
					rows = append(rows, []string{v.Target, v.Field, fmt.Sprint(v.Value), v.From})
					data = append(data, v)
				}
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"target", "field", "value", "from"},
				Body: rows,
				Data: data,
			})
		},
	}
	sf.register(cmd)
	return cmd
}

// profileRow is one access profile for nav inventory access.
type profileRow struct {
	Name    string            `json:"name" yaml:"name"`
	Profile inventory.Profile `json:"profile" yaml:"profile"`
	Targets []string          `json:"targets" yaml:"targets"`
}

func newInventoryAccessCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "access",
		Short: "List access profiles and the targets each applies to",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			inv, err := o.loadInventory()
			if err != nil {
				return err
			}
			applies := map[string][]string{}
			for _, t := range inv.Targets {
				for _, n := range inv.ProfilesFor(t) {
					applies[n] = append(applies[n], t.Name)
				}
			}
			var rows [][]string
			data := []profileRow{}
			for _, n := range slices.Sorted(maps.Keys(inv.Access)) {
				p := inv.Access[n]
				disc := ""
				if p.Discover {
					disc = "yes"
				}
				ts := applies[n]
				if ts == nil {
					ts = []string{}
				}
				rows = append(rows, []string{n, p.Match.String(), dash(p.Transport), dash(p.User), dash(p.Credentials), dash(disc), dash(strings.Join(ts, ","))})
				data = append(data, profileRow{Name: n, Profile: p, Targets: ts})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"profile", "match", "transport", "user", "credentials", "discover", "targets"},
				Body: rows,
				Data: data,
			})
		},
	}
}
