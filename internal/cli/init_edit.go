package cli

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/setup"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/workspace"
)

// siteEditor changes one existing site. Every change is applied to work
// at once (so the next question sees it); orig is what is on disk until
// the user saves.
type siteEditor struct {
	z          *wizard
	p          *workspace.Project
	site       string
	path       string
	orig, work []byte
	addSite    bool
}

// runEdit changes an existing site: project and site from the arguments,
// the answers file, $NAVIGATOR_PROJECT/$NAVIGATOR_SITE or the current
// selection, else (on a terminal) picked from a list.
func (o *options) runEdit(cmd *cobra.Command, f *initFlags, project, site string) error {
	z, err := o.newWizard(cmd, f)
	if err != nil {
		return err
	}
	e, err := z.openSite(project, site)
	if err != nil {
		return err
	}
	if z.interactive() {
		err = e.menu()
	} else {
		err = e.replay()
	}
	if err != nil {
		return err
	}
	if err := e.save(); err != nil {
		return err
	}
	if f.saveAnswers != "" {
		if err := z.a.Save(f.saveAnswers); err != nil {
			return err
		}
		z.say("answers saved to %s (nav init --edit --answers %s replays them)", f.saveAnswers, f.saveAnswers)
	}
	if e.addSite {
		z.a = &setup.Answers{Project: e.p.Name}
		return z.create(true)
	}
	return nil
}

func (z *wizard) openSite(project, site string) (*siteEditor, error) {
	if project == "" {
		project = z.a.Project
	}
	if site == "" {
		site = z.a.Site
	}
	if project == "" {
		project = os.Getenv("NAVIGATOR_PROJECT")
	}
	if project == "" {
		c, err := z.ws.Context()
		if err != nil {
			return nil, err
		}
		project = c.Project
		if site == "" {
			site = c.Site
		}
	}
	if site == "" {
		site = os.Getenv("NAVIGATOR_SITE")
	}
	if project == "" {
		ps, err := z.ws.Projects()
		if err != nil {
			return nil, err
		}
		if len(ps) == 0 {
			return nil, errors.New("no projects yet: nav init sets one up")
		}
		if !z.interactive() {
			return nil, errors.New("no project selected: set project in the answers file, or pass --project")
		}
		opts := make([]module.Choice, len(ps))
		for i, p := range ps {
			opts[i] = module.Choice{Value: p.Name, Label: p.Name + labelNote(p.Description)}
		}
		if project, err = z.ask.ask(prompt{id: "edit.project", kind: pSelect, title: "Which project?", options: opts, value: ps[0].Name}); err != nil {
			return nil, err
		}
	}
	p, err := z.ws.Project(project)
	if err != nil {
		return nil, err
	}
	if site == "" {
		sites, err := z.ws.Sites(p)
		if err != nil {
			return nil, err
		}
		site = p.DefaultSite
		if z.interactive() && len(sites) > 1 {
			opts := make([]module.Choice, len(sites))
			for i, s := range sites {
				opts[i] = module.Choice{Value: s.Name, Label: s.Name + labelNote(s.Description)}
			}
			if site, err = z.ask.ask(prompt{id: "edit.site", kind: pSelect, title: "Which site of " + p.Name + "?", options: opts, value: site}); err != nil {
				return nil, err
			}
		}
	}
	if _, err := z.ws.Site(p, site); err != nil {
		return nil, err
	}
	z.a.Project, z.a.Site = p.Name, site
	if z.a.Network == "" {
		z.a.Network = "default"
	}
	transport.UseKeyringService(keyringService(p.Name, p.SharedKeyring))
	if err := z.useSite(p.Name, site); err != nil {
		return nil, err
	}
	sc, _ := z.o.currentScope()
	e := &siteEditor{z: z, p: p, site: site, path: sc.Inventory}
	src, err := os.ReadFile(e.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		src, err = setup.NewInventory(setup.NewSite{Network: z.a.Network, Date: z.date})
		if err != nil {
			return nil, err
		}
		z.say("site %s/%s has no inventory yet; starting %s", p.Name, site, e.path)
	case err != nil:
		return nil, err
	default:
		e.orig = src
	}
	if _, err := inventory.Parse(src); err != nil {
		return nil, fmt.Errorf("%s: %w; fix it first", e.path, err)
	}
	e.work = src
	return e, nil
}

func (e *siteEditor) inv() *inventory.Inventory {
	inv, err := inventory.Parse(e.work)
	if err != nil {
		return &inventory.Inventory{}
	}
	return inv
}

func (e *siteEditor) apply(ed setup.Edit) error {
	out, err := setup.ApplyEdit(e.work, ed)
	if err != nil {
		return err
	}
	e.work = out
	return nil
}

// setUp returns the device types the site has a profile for.
func (e *siteEditor) setUp() []module.SetupSpec {
	var out []module.SetupSpec
	inv := e.inv()
	for _, s := range e.z.specs {
		if _, ok := e.z.a.Devices[s.Type]; ok || inventoryHasType(inv, s) {
			out = append(out, s)
		}
	}
	return out
}

func (e *siteEditor) menu() error {
	z := e.z
	for {
		inv := e.inv()
		net := inv.Discovery.Networks[z.a.Network]
		profiles := slicesSorted(inv.Access)
		z.say("\n%s/%s: %d target(s); access profiles %s; sweep ranges %s", e.p.Name, e.site, len(inv.Targets), dash(strings.Join(profiles, ", ")), dash(strings.Join(net.Ranges, ", ")))
		changed := !bytes.Equal(e.orig, e.work) || len(z.keys) > 0
		opts := []module.Choice{
			{Value: "device", Label: "Add a device type, or change how nav logs in to one"},
			{Value: "remove-device", Label: "Remove a device type (access profile)"},
			{Value: "ranges", Label: "Change the networks to sweep"},
			{Value: "rescan", Label: "Sweep again and review what is new or gone"},
			{Value: "add-target", Label: "Add a device by address"},
			{Value: "remove-targets", Label: "Remove targets"},
			{Value: "hostkeys", Label: "Trust SSH host keys of targets that have none"},
			{Value: "add-site", Label: "Add another site to " + e.p.Name},
			// These two change the project, not navigator.yaml: they apply
			// at once, not with the save below.
			{Value: "remove-site", Label: "Remove a site of " + e.p.Name + " (applies at once)"},
			{Value: "project", Label: "Change the project's description or default site (applies at once)"},
			{Value: "done", Label: "Done: review the changes and save"},
			{Value: "quit", Label: "Quit without saving"},
		}
		def := "device"
		if changed {
			def = "done"
		}
		choice, err := z.ask.ask(prompt{id: "edit.menu", kind: pSelect, title: "What do you want to change?", options: opts, value: def})
		if err != nil {
			return err
		}
		switch choice {
		case "device":
			err = e.changeDevice()
		case "remove-device":
			err = e.removeDevices()
		case "ranges":
			err = e.changeRanges()
		case "rescan":
			err = e.rescan()
		case "add-target":
			err = e.addByHand()
		case "remove-targets":
			err = e.removeTargets()
		case "hostkeys":
			err = e.hostKeys(inv.Targets)
		case "add-site":
			e.addSite = true
			return nil
		case "remove-site":
			err = e.removeSite()
		case "project":
			err = e.projectDetails()
		case "done":
			return nil
		case "quit":
			if changed {
				ok, err := askConfirm(z.ask, "edit.discard", "Throw the changes away?", "", false)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
			}
			return errAborted
		}
		if errors.Is(err, errAborted) {
			return err
		}
		if err != nil {
			z.say("not changed: %v", err)
		}
	}
}

// replay applies an answers file: what it sets, and nothing else.
func (e *siteEditor) replay() error {
	z := e.z
	if err := z.stepDevices(nil, nil); err != nil {
		return err
	}
	inv := e.inv()
	for _, s := range z.specs {
		d, ok := z.a.Devices[s.Type]
		if !ok {
			continue
		}
		name := d.Profile
		if name == "" {
			name = s.Type
			if ns := profilesFor(inv, s); len(ns) > 0 {
				name = ns[0]
			}
		}
		if err := e.putProfile(s, name, d.Values); err != nil {
			return err
		}
	}
	var drop []string
	for _, r := range z.a.RemoveDevices {
		if _, ok := inv.Access[r]; ok {
			drop = append(drop, r)
		} else if s, ok := setup.Spec(z.specs, r); ok {
			drop = append(drop, profilesFor(inv, s)...)
		}
	}
	if len(drop) > 0 {
		if err := e.apply(setup.Edit{RemoveProfiles: drop}); err != nil {
			return err
		}
	}
	if z.a.Ranges != nil || z.a.Timing != "" {
		if err := z.stepNetworks(nil, ""); err != nil {
			return err
		}
		if err := e.apply(setup.Edit{Network: z.a.Network, Ranges: z.a.Ranges, Timing: z.a.Timing}); err != nil {
			return err
		}
	}
	if setup.Bool(z.a.Sweep, false) {
		if err := e.rescan(); err != nil {
			return err
		}
	}
	ts, cs, err := z.targetsFrom(nil, e.inv())
	if err != nil {
		return err
	}
	if err := e.apply(setup.Edit{AddTargets: ts, Comments: cs, RemoveTargets: z.a.RemoveTargets}); err != nil {
		return err
	}
	return e.hostKeys(e.inv().Targets)
}

// putProfile writes device type s's answers to profile name, keeping the
// match of a profile that is already there.
func (e *siteEditor) putProfile(s module.SetupSpec, name string, vals map[string]string) error {
	p, err := setup.BuildProfile(s, vals)
	if err != nil {
		return err
	}
	if old, ok := e.inv().Access[name]; ok {
		p.Match = old.Match
		if s.Transport != "" && old.Transport != "" {
			p.Transport = old.Transport
		}
	}
	return e.apply(setup.Edit{Profiles: []setup.ProfileEdit{{Name: name, Spec: s, Profile: p}}})
}

func (e *siteEditor) changeDevice() error {
	z := e.z
	inv := e.inv()
	opts := make([]module.Choice, len(z.specs))
	for i, s := range z.specs {
		note := " (not set up)"
		if ns := profilesFor(inv, s); len(ns) > 0 {
			note = " (access " + strings.Join(ns, ", ") + ")"
		}
		opts[i] = module.Choice{Value: s.Type, Label: s.Title + note}
	}
	typ, err := z.ask.ask(prompt{id: "edit.device", kind: pSelect, title: "Which device type?", options: opts, value: z.specs[0].Type})
	if err != nil {
		return err
	}
	s, _ := setup.Spec(z.specs, typ)
	names := profilesFor(inv, s)
	name := s.Type
	switch {
	case len(names) == 1:
		name = names[0]
	case len(names) > 1:
		o := []module.Choice{}
		for _, n := range names {
			o = append(o, module.Choice{Value: n, Label: n + ": " + profileText(inv.Access[n])})
		}
		if name, err = z.ask.ask(prompt{id: "edit.profile", kind: pSelect, title: "Which of its profiles?", options: o, value: names[0]}); err != nil {
			return err
		}
	}
	cur := setup.ProfileValues(s, inv.Access[name])
	if _, ok := inv.Access[name]; !ok {
		cur = nil
	}
	vals, err := z.askProfile(s, cur)
	if err != nil {
		return err
	}
	if err := e.putProfile(s, name, vals); err != nil {
		return err
	}
	d := setup.Device{Values: vals}
	if name != s.Type {
		d.Profile = name
	}
	if z.a.Devices == nil {
		z.a.Devices = map[string]setup.Device{}
	}
	z.a.Devices[s.Type] = d
	return nil
}

func (e *siteEditor) removeDevices() error {
	z := e.z
	inv := e.inv()
	if len(inv.Access) == 0 {
		z.say("there are no access profiles")
		return nil
	}
	var opts []module.Choice
	for _, n := range slicesSorted(inv.Access) {
		users := 0
		for _, t := range inv.Targets {
			if slices.Contains(inv.ProfilesFor(t), n) {
				users++
			}
		}
		opts = append(opts, module.Choice{Value: n, Label: fmt.Sprintf("%s: %s (%d target(s) use it)", n, profileText(inv.Access[n]), users)})
	}
	drop, err := z.ask.askMulti(prompt{id: "edit.remove-device", title: "Remove which access profiles?", help: "Their targets stay; they lose the login the profile gave them.", options: opts})
	if err != nil || len(drop) == 0 {
		return err
	}
	if err := e.apply(setup.Edit{RemoveProfiles: drop}); err != nil {
		return err
	}
	z.a.RemoveDevices = append(z.a.RemoveDevices, drop...)
	return nil
}

func (e *siteEditor) changeRanges() error {
	z := e.z
	net := e.inv().Discovery.Networks[z.a.Network]
	cur := net.Ranges
	if cur == nil {
		cur = []string{}
	}
	if err := z.stepNetworks(cur, net.Timing); err != nil {
		return err
	}
	rs := z.a.Ranges
	if rs == nil {
		rs = []string{}
	}
	return e.apply(setup.Edit{Network: z.a.Network, Ranges: rs, Timing: z.a.Timing})
}

// rescan sweeps the site's ranges, offers what is new, and (asking)
// targets in the ranges that no longer answer.
func (e *siteEditor) rescan() error {
	z := e.z
	inv := e.inv()
	if len(z.a.Ranges) == 0 {
		z.a.Ranges = inv.Discovery.Networks[z.a.Network].Ranges
		z.a.Timing = cmpOr(z.a.Timing, inv.Discovery.Networks[z.a.Network].Timing)
	}
	if len(z.a.Ranges) == 0 {
		if !z.interactive() {
			return errors.New("sweep: no ranges (set ranges in the answers file)")
		}
		if err := e.changeRanges(); err != nil {
			return err
		}
		if len(z.a.Ranges) == 0 {
			return nil
		}
		inv = e.inv()
	}
	types := e.setUp()
	claim, other, seen, prefixes, err := z.sweep(inv, types)
	if err != nil {
		return err
	}
	keep, err := z.review(claim, other)
	if err != nil {
		return err
	}
	ts, cs, err := z.targetsFrom(keep, inv)
	if err != nil {
		return err
	}
	if err := e.apply(setup.Edit{AddTargets: ts, Comments: cs}); err != nil {
		return err
	}
	var gone []module.Choice
	for _, t := range inv.Targets {
		a, err := netip.ParseAddr(t.Address)
		if err != nil || !prefixes.Contains(a.String()) || seen[a.String()] {
			continue
		}
		gone = append(gone, module.Choice{Value: t.Name, Label: t.Name + " " + t.Address})
	}
	if len(gone) == 0 || !z.interactive() {
		for _, g := range gone {
			z.say("%s did not answer the sweep", g.Label)
		}
		return nil
	}
	drop, err := z.ask.askMulti(prompt{id: "rescan.gone", title: "These targets did not answer the sweep. Remove any?", help: "A device that is off, or firewalled, also does not answer. Nothing is ticked for you.", options: gone})
	if err != nil || len(drop) == 0 {
		return err
	}
	z.a.RemoveTargets = append(z.a.RemoveTargets, drop...)
	return e.apply(setup.Edit{RemoveTargets: drop})
}

func (e *siteEditor) addByHand() error {
	z := e.z
	types := e.setUp()
	if len(types) == 0 {
		z.say("set up a device type first")
		return nil
	}
	saved := z.a.Devices
	z.a.Devices = map[string]setup.Device{}
	for _, s := range types {
		z.a.Devices[s.Type] = saved[s.Type]
	}
	err := z.stepHandTargets(true)
	z.a.Devices = saved
	if err != nil {
		return err
	}
	ts, cs, err := z.targetsFrom(nil, e.inv())
	if err != nil {
		return err
	}
	return e.apply(setup.Edit{AddTargets: ts, Comments: cs})
}

func (e *siteEditor) removeTargets() error {
	z := e.z
	inv := e.inv()
	if len(inv.Targets) == 0 {
		z.say("there are no targets")
		return nil
	}
	opts := make([]module.Choice, len(inv.Targets))
	for i, t := range inv.Targets {
		opts[i] = module.Choice{Value: t.Name, Label: fmt.Sprintf("%-16s %-15s %s", t.Name, t.Address, t.Platform)}
	}
	drop, err := z.ask.askMulti(prompt{id: "edit.remove-targets", title: "Remove which targets?", options: opts})
	if err != nil || len(drop) == 0 {
		return err
	}
	z.a.RemoveTargets = append(z.a.RemoveTargets, drop...)
	return e.apply(setup.Edit{RemoveTargets: drop})
}

func (e *siteEditor) hostKeys(targets []inventory.Target) error {
	inv := e.inv()
	return e.z.stepHostKeys(inv, targets, e.z.o.knownHostsInUse(inv))
}

func (e *siteEditor) removeSite() error {
	z := e.z
	sites, err := z.ws.Sites(e.p)
	if err != nil {
		return err
	}
	var opts []module.Choice
	for _, s := range sites {
		if s.Name != e.p.DefaultSite && s.Name != e.site {
			opts = append(opts, module.Choice{Value: s.Name, Label: s.Name + labelNote(s.Description)})
		}
	}
	if len(opts) == 0 {
		z.say("no site to remove: the default site (%s) and the one being edited (%s) stay", e.p.DefaultSite, e.site)
		return nil
	}
	name, err := z.ask.ask(prompt{id: "edit.remove-site", kind: pSelect, title: "Remove which site?", options: opts, value: opts[0].Value})
	if err != nil {
		return err
	}
	ok, err := askConfirm(z.ask, "edit.remove-site.confirm", "Delete site "+name+" with its inventory, maps, runs and baselines? This cannot be undone.", "", false)
	if err != nil || !ok {
		return err
	}
	if err := z.ws.RemoveSite(e.p, name); err != nil {
		return err
	}
	if cur, _ := z.ws.Context(); cur.Project == e.p.Name && cur.Site == name {
		_ = z.ws.SetContext(workspace.Context{Project: e.p.Name})
	}
	z.say("removed site %s/%s", e.p.Name, name)
	return nil
}

func (e *siteEditor) projectDetails() error {
	z := e.z
	d, err := z.ask.ask(prompt{id: "edit.description", kind: pInput, title: "Description of " + e.p.Name, value: e.p.Description})
	if err != nil {
		return err
	}
	sites, err := z.ws.Sites(e.p)
	if err != nil {
		return err
	}
	def := e.p.DefaultSite
	if len(sites) > 1 {
		opts := make([]module.Choice, len(sites))
		for i, s := range sites {
			opts[i] = module.Choice{Value: s.Name, Label: s.Name}
		}
		if def, err = z.ask.ask(prompt{id: "edit.default-site", kind: pSelect, title: "Default site", options: opts, value: def}); err != nil {
			return err
		}
	}
	e.p.Description, e.p.DefaultSite = d, def
	if err := z.ws.SaveProject(e.p); err != nil {
		return err
	}
	z.say("saved project %s", e.p.Name)
	return nil
}

// save shows the diff of navigator.yaml, writes it once confirmed, then
// trusts the chosen host keys and offers a collect and baseline.
func (e *siteEditor) save() error {
	z := e.z
	changed := !bytes.Equal(e.orig, e.work)
	if !changed && len(z.keys) == 0 {
		z.say("no changes to %s", e.path)
		return nil
	}
	if changed {
		z.say("\nchanges to %s:", e.path)
		for _, l := range lineDiff(e.orig, e.work) {
			z.say("%s", l)
		}
		if z.interactive() {
			ok, err := askConfirm(z.ask, "edit.save", "Save these changes?", "", true)
			if err != nil {
				return err
			}
			if !ok {
				return errAborted
			}
		}
		// The file may have been changed (by hand, or by another nav)
		// while the wizard was open: writing work would drop that.
		now, err := os.ReadFile(e.path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !bytes.Equal(now, e.orig) {
			return fmt.Errorf("%s changed outside the wizard while it was open; nothing was saved to it (run nav init --edit again to make your changes on top of the new file)", e.path)
		}
		if err := writeFile(e.path, e.work); err != nil {
			return err
		}
		z.say("saved %s", e.path)
	}
	inv, err := inventory.Parse(e.work)
	if err != nil {
		return err
	}
	if err := z.writeKeys(z.o.knownHostsInUse(inv)[0]); err != nil {
		return err
	}
	if !changed || e.addSite {
		return nil
	}
	if z.a.Baseline == "" {
		z.a.Baseline = "edit-" + z.date
	}
	if z.a.Collect == nil && !z.interactive() {
		return nil
	}
	if z.a.Collect == nil {
		z.a.Collect = setup.Ptr(false)
	}
	return z.maybeFirstRun("after nav init --edit")
}

// lineDiff is a short unified-style diff of two files: changed lines
// with one line of context.
func lineDiff(a, b []byte) []string {
	x := strings.Split(strings.TrimSuffix(string(a), "\n"), "\n")
	y := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(a) == 0 {
		x = nil
	}
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		c    byte
		s    string
		line int
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], j + 1})
			i, j = i+1, j+1
		case j < m && (i == n || lcs[i][j+1] > lcs[i+1][j]):
			ops = append(ops, op{'+', y[j], j + 1})
			j++
		default:
			ops = append(ops, op{'-', x[i], j + 1})
			i++
		}
	}
	near := func(k int) bool {
		for d := -1; d <= 1; d++ {
			if k+d >= 0 && k+d < len(ops) && ops[k+d].c != ' ' {
				return true
			}
		}
		return false
	}
	var out []string
	last := -2
	for k, o := range ops {
		if !near(k) {
			continue
		}
		if k != last+1 {
			out = append(out, "@@ line "+strconv.Itoa(o.line))
		}
		out = append(out, string(o.c)+" "+o.s)
		last = k
	}
	return out
}
