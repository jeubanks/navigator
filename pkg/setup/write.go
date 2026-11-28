package setup

import (
	"fmt"
	"strings"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
)

// NewSite is what a new site's inventory file is written from.
type NewSite struct {
	Network  string
	Ranges   []string
	Timing   string
	Date     string
	Profiles []inventory.NamedProfile
	Targets  []inventory.Target
	// Comments go above each target, by index.
	Comments [][]string
}

// NewInventory writes a site's first navigator.yaml: every option nav
// understands, the unused ones commented out, with the chosen access
// profiles, sweep ranges and targets set.
func NewInventory(n NewSite) ([]byte, error) {
	src := inventory.Starter(inventory.StarterOptions{
		Network: n.Network, Ranges: n.Ranges, Timing: n.Timing, Date: n.Date,
		By: "nav init", Access: n.Profiles, SweepRanges: len(n.Ranges) > 0,
	})
	if n.Timing != "" {
		d, err := inventory.NewDoc(src)
		if err != nil {
			return nil, err
		}
		if err := d.Set([]string{"discovery", "networks", networkName(n.Network), "timing"}, n.Timing); err != nil {
			return nil, err
		}
		src = d.Bytes()
	}
	return appendTargets(src, n.Targets, n.Comments)
}

func networkName(n string) string {
	if n == "" {
		return "default"
	}
	return n
}

// appendTargets adds targets, each written with only what the profiles
// do not supply and a note of the profile that does.
func appendTargets(src []byte, targets []inventory.Target, comments [][]string) ([]byte, error) {
	if len(targets) == 0 {
		if _, err := inventory.Parse(src); err != nil {
			return nil, fmt.Errorf("written inventory does not parse (%w)", err)
		}
		return src, nil
	}
	inv, err := inventory.Parse(src)
	if err != nil {
		return nil, err
	}
	out := make([]inventory.Target, len(targets))
	for i, t := range targets {
		t = inv.Minimize(t)
		if r, err := inv.Resolve(t); err == nil {
			t.Origins = r.Origins
		}
		out[i] = t
	}
	return inventory.AppendTargets(src, out, comments)
}

// ProfileEdit is an access profile to add or change in update mode.
type ProfileEdit struct {
	Name    string
	Spec    module.SetupSpec
	Profile inventory.Profile
}

// Edit is a change to an existing inventory file.
type Edit struct {
	Profiles       []ProfileEdit
	RemoveProfiles []string
	Network        string
	// Ranges and Timing replace the network's when set.
	Ranges        []string
	Timing        string
	AddTargets    []inventory.Target
	Comments      [][]string
	RemoveTargets []string
}

// Empty reports whether e changes nothing.
func (e Edit) Empty() bool {
	return len(e.Profiles) == 0 && len(e.RemoveProfiles) == 0 && e.Ranges == nil && e.Timing == "" &&
		len(e.AddTargets) == 0 && len(e.RemoveTargets) == 0
}

// ApplyEdit changes an inventory file in place: only the lines of what
// changes are rewritten, so comments and hand edits elsewhere stay. In a
// profile it changes only the fields its device type asks about; a field
// the new answers leave unset is commented out, not deleted, so the file
// keeps listing it.
func ApplyEdit(src []byte, e Edit) ([]byte, error) {
	d, err := inventory.NewDoc(src)
	if err != nil {
		return nil, err
	}
	cur, err := inventory.Parse(src)
	if err != nil {
		return nil, err
	}
	for _, pe := range e.Profiles {
		if err := editProfile(d, cur, pe); err != nil {
			return nil, fmt.Errorf("access.%s: %w", pe.Name, err)
		}
	}
	for _, n := range e.RemoveProfiles {
		if err := d.Delete("access", n); err != nil {
			return nil, err
		}
	}
	net := []string{"discovery", "networks", networkName(e.Network)}
	if e.Ranges != nil {
		if err := d.Set(append(net, "ranges"), inventory.FlowList(e.Ranges)); err != nil {
			return nil, err
		}
	}
	if e.Timing != "" {
		if err := d.Set(append(net, "timing"), e.Timing); err != nil {
			return nil, err
		}
	}
	if len(e.RemoveTargets) > 0 {
		if _, err := d.RemoveTargets(e.RemoveTargets); err != nil {
			return nil, err
		}
	}
	out, err := appendTargets(d.Bytes(), e.AddTargets, e.Comments)
	if err != nil {
		return nil, fmt.Errorf("edited inventory does not parse (%w); nothing written", err)
	}
	return out, nil
}

func editProfile(d *inventory.Doc, cur *inventory.Inventory, pe ProfileEdit) error {
	old, exists := cur.Access[pe.Name]
	if !exists {
		return d.SetBlock([]string{"access", pe.Name}, inventory.RenderProfile(pe.Name, pe.Profile, ""))
	}
	base := []string{"access", pe.Name}
	if !old.Match.Equal(pe.Profile.Match) {
		if err := d.Set(append(base, "match"), inventory.MatchFlow(pe.Profile.Match)); err != nil {
			return err
		}
	}
	fields := Fields(pe.Spec)
	if pe.Spec.Transport != "" && !strings.Contains(strings.Join(fields, ","), "transport") {
		fields = append(fields, "transport")
	}
	for _, f := range fields {
		path := append(append([]string{}, base...), strings.Split(f, ".")...)
		was, had := fieldText(old, f)
		now, set := fieldText(pe.Profile, f)
		switch {
		case set && (!had || was != now):
			if err := d.Set(path, now); err != nil {
				return err
			}
		case !set && had && d.Has(path...):
			if err := d.CommentOut(path...); err != nil {
				return err
			}
		}
	}
	return nil
}
