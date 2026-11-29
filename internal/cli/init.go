package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/setup"
	"github.com/jeubanks/navigator/pkg/transport"
	"github.com/jeubanks/navigator/pkg/workspace"
)

type initFlags struct {
	answers     string
	saveAnswers string
	edit        bool
	accessible  bool
}

func newInitCmd(o *options) *cobra.Command {
	f := &initFlags{}
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up a project and site step by step, or change one (--edit)",
		Long: `init walks through setting up a site instead of many single commands:

  1. the project (customer) and site, and where nav keeps its data;
  2. the networks to sweep: this machine's subnets to tick (none is ticked
     when it is on several), or ranges to type;
  3. the kinds of devices there (one per module that offers it: Linux,
     MikroTik RouterOS, switches over SNMP), each asking once how nav logs
     in to all devices of that kind: an access profile. Secrets are only
     ever written as references; a keyring password can be stored right
     away in the project's own keyring service;
  4. a gentle sweep (no logins), a table of what it found to keep or drop,
     and the SSH host keys to trust in the site's own known_hosts;
  5. the site's navigator.yaml, listing every option with the unused ones
     commented out, then a first read-only collect and check saved as the
     baseline day0.

--edit (or nav project edit, nav site edit) changes an existing site the
same way: add, change or remove device types and their logins, change the
ranges, sweep again and review what is new or gone, add or remove targets
and sites. Only the lines that change are rewritten, so comments and hand
edits in navigator.yaml stay; nothing is saved to it before you see the
diff, and not at all if the file changed on disk meanwhile. Removing a
site and changing the project's description or default site apply at
once.

--save-answers writes what you chose to a file (references only, never a
secret); --answers replays such a file without asking anything, on this
machine or another.`,
		Example: `  nav init
  nav init --save-answers acme-hq.yaml
  nav init --answers acme-hq.yaml
  nav init --edit
  nav --project acme --site hq init --edit
  nav init --edit --answers add-snmp.yaml`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{noScopeAnnotation: "1"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.edit {
				return o.runEdit(cmd, f, o.projectFlag, o.siteFlag)
			}
			return o.runInit(cmd, f, "")
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.answers, "answers", "", "replay an answers file instead of asking")
	fl.StringVar(&f.saveAnswers, "save-answers", "", "write the answers to this file, for --answers")
	fl.BoolVar(&f.edit, "edit", false, "change the current (or --project/--site) site instead of setting up a new one")
	fl.BoolVar(&f.accessible, "accessible", false, "plain line-by-line prompts (screen readers, simple terminals)")
	return cmd
}

// editCmd is nav project edit and nav site edit: nav init --edit for a
// named project or site.
func editCmd(o *options, use, short string, site bool) *cobra.Command {
	f := &initFlags{edit: true}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Long: `Change a site step by step, as nav init --edit does: device types and their
logins, sweep ranges, a new sweep to review, targets, host keys and the
project's sites. Only the lines that change in navigator.yaml are
rewritten, and nothing is saved to it before you see the diff (removing a
site and changing the project's details apply at once).`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, siteName := o.projectFlag, o.siteFlag
			if len(args) == 1 {
				if site {
					siteName = args[0]
				} else {
					project = args[0]
				}
			}
			if site && project == "" {
				_, p, err := o.selectedProject()
				if err != nil {
					return err
				}
				project = p.Name
			}
			return o.runEdit(cmd, f, project, siteName)
		},
	}
	cmd.Flags().StringVar(&f.answers, "answers", "", "apply an answers file instead of asking")
	cmd.Flags().StringVar(&f.saveAnswers, "save-answers", "", "write the changes as an answers file")
	cmd.Flags().BoolVar(&f.accessible, "accessible", false, "plain line-by-line prompts (screen readers, simple terminals)")
	return cmd
}

// newWizard prepares a run: answers from the file, or a terminal to ask on.
func (o *options) newWizard(cmd *cobra.Command, f *initFlags) (*wizard, error) {
	ws, err := o.workspace()
	if err != nil {
		return nil, err
	}
	z := &wizard{o: o, cmd: cmd, ws: ws, errw: cmd.ErrOrStderr(), specs: o.reg.SetupSpecs(), date: time.Now().Format("2006-01-02")}
	if len(z.specs) == 0 {
		return nil, errors.New("no module offers a device type to set up")
	}
	if f.answers != "" {
		if z.a, err = setup.Load(f.answers); err != nil {
			return nil, err
		}
		return z, nil
	}
	if !stdinIsTerminal() {
		return nil, errors.New("nav init asks questions and needs a terminal; replay a file with --answers instead")
	}
	z.a = &setup.Answers{}
	z.ask = newAsker(cmd, f)
	return z, nil
}

// newAsker is the terminal asker; a variable so tests can script it.
var newAsker = func(cmd *cobra.Command, f *initFlags) asker {
	return &huhAsker{ctx: cmd.Context(), accessible: f.accessible, out: cmd.ErrOrStderr()}
}

// runInit sets up a new site, in a new project or in project (when set).
func (o *options) runInit(cmd *cobra.Command, f *initFlags, project string) error {
	z, err := o.newWizard(cmd, f)
	if err != nil {
		return err
	}
	if project != "" {
		z.a.Project = project
	}
	if err := z.create(project != ""); err != nil {
		return err
	}
	if f.saveAnswers != "" {
		if err := z.a.Save(f.saveAnswers); err != nil {
			return err
		}
		z.say("answers saved to %s (nav init --answers %s replays them)", f.saveAnswers, f.saveAnswers)
	}
	return nil
}

// create runs the setup of a new site.
func (z *wizard) create(projectFixed bool) error {
	if z.interactive() {
		z.say("nav init: set up a site step by step. Ctrl+C stops; nothing is written until you confirm.\n")
	}
	p, newProject, err := z.stepProject(projectFixed)
	if err != nil {
		return err
	}
	transport.UseKeyringService(keyringService(p.Name, p.SharedKeyring))
	if err := z.stepNetworks(nil, ""); err != nil {
		return err
	}
	if err := z.stepDevices(nil, nil); err != nil {
		return err
	}
	if len(z.a.Devices) == 0 {
		return setup.ErrNoDevices
	}
	profiles, err := z.profiles()
	if err != nil {
		return err
	}
	draft, err := setup.NewInventory(setup.NewSite{Network: z.a.Network, Ranges: z.a.Ranges, Timing: z.a.Timing, Date: z.date, Profiles: profiles})
	if err != nil {
		return err
	}
	dinv, err := inventory.Parse(draft)
	if err != nil {
		return err
	}

	var keep []found
	if len(z.a.Ranges) > 0 && setup.Bool(z.a.Sweep, true) {
		go1 := true
		if z.interactive() {
			if go1, err = askConfirm(z.ask, "sweep", "Sweep "+strings.Join(z.a.Ranges, ", ")+" now?", "TCP connects, the ARP table, MikroTik MNDP; no logins.", true); err != nil {
				return err
			}
			z.a.Sweep = setup.Ptr(go1)
		}
		if go1 {
			claim, other, _, _, err := z.sweep(dinv, z.ticked())
			if err != nil {
				return err
			}
			if keep, err = z.review(claim, other); err != nil {
				return err
			}
		}
	}
	if err := z.stepHandTargets(len(keep) == 0); err != nil {
		return err
	}
	targets, comments, err := z.targetsFrom(keep, dinv)
	if err != nil {
		return err
	}
	src, err := setup.NewInventory(setup.NewSite{Network: z.a.Network, Ranges: z.a.Ranges, Timing: z.a.Timing, Date: z.date, Profiles: profiles, Targets: targets, Comments: comments})
	if err != nil {
		return err
	}
	final, err := inventory.Parse(src)
	if err != nil {
		return err
	}
	if err := z.stepHostKeys(final, final.Targets, nil); err != nil {
		return err
	}

	// Summary, then write.
	site := workspace.Site{Name: z.a.Site, Description: z.a.SiteNote}
	where := z.ws.SiteDir(p, site.Name)
	z.say("\nproject %s, site %s in %s", p.Name, site.Name, where)
	for _, np := range profiles {
		z.say("  access %-12s %s", np.Name, profileText(np.Profile))
	}
	for _, t := range final.Targets {
		z.say("  target %-12s %s %s", t.Name, t.Address, t.Platform)
	}
	if len(z.a.Ranges) > 0 {
		z.say("  sweep  %s (%s)", strings.Join(z.a.Ranges, ", "), cmpOr(z.a.Timing, "balanced"))
	}
	if z.interactive() {
		ok, err := askConfirm(z.ask, "write", "Create the site and write its navigator.yaml?", "", true)
		if err != nil {
			return err
		}
		if !ok {
			return errAborted
		}
	}
	if newProject {
		err = z.ws.AddProject(*p, site, src)
	} else {
		err = z.ws.AddSite(p, site, src)
	}
	if err != nil {
		return err
	}
	z.say("wrote %s", filepath.Join(where, workspace.InventoryFile))
	if setup.Bool(z.a.Use, true) {
		if err := z.ws.SetContext(workspace.Context{Project: p.Name, Site: site.Name}); err != nil {
			return err
		}
		z.say("now using %s/%s", p.Name, site.Name)
	}
	if err := z.useSite(p.Name, site.Name); err != nil {
		return err
	}
	sc, _ := z.o.currentScope()
	if err := z.writeKeys(sc.KnownHostsFile()); err != nil {
		return err
	}
	return z.maybeFirstRun("first run of nav init")
}

// useSite points the rest of the run at project/site.
func (z *wizard) useSite(project, site string) error {
	z.o.projectFlag, z.o.siteFlag, z.o.scope = project, site, nil
	z.o.inventoryPath = ""
	_, err := z.o.currentScope()
	return err
}

// maybeFirstRun asks for (or replays) the first collect and check and its
// baseline.
func (z *wizard) maybeFirstRun(note string) error {
	run := setup.Bool(z.a.Collect, true)
	name := z.a.Baseline
	if name == "" {
		name = "day0"
	}
	if z.interactive() {
		var err error
		if run, err = askConfirm(z.ask, "collect", "Run a read-only collect and check now, and save it as a baseline?", "Logs in to the targets; passwords set to prompt are asked for now.", run); err != nil {
			return err
		}
		z.a.Collect = setup.Ptr(run)
		if run {
			if name, err = z.ask.ask(prompt{id: "baseline", kind: pInput, title: "Baseline name", help: "nav diff " + name + " compares the site with it later.", value: name, validate: func(s string) error {
				return workspace.ValidName("baseline", s)
			}}); err != nil {
				return err
			}
			z.a.Baseline = name
		}
	}
	if !run {
		if name == "-" {
			name = "day0"
		}
		z.say("next: nav check, then nav baseline save %s", name)
		return nil
	}
	return z.firstRun(name, note)
}

// stepProject picks or names the project and names the new site.
func (z *wizard) stepProject(fixed bool) (*workspace.Project, bool, error) {
	a := z.a
	if z.interactive() && !fixed {
		ps, err := z.ws.Projects()
		if err != nil {
			return nil, false, err
		}
		if len(ps) > 0 {
			opts := []module.Choice{{Value: "", Label: "+ a new project"}}
			for _, p := range ps {
				opts = append(opts, module.Choice{Value: p.Name, Label: "add a site to " + p.Name + labelNote(p.Description)})
			}
			if a.Project, err = z.ask.ask(prompt{id: "project.pick", kind: pSelect, title: "Which project?", help: "A project is a customer or engagement; its sites never share data or keyring entries with another project's.", options: opts}); err != nil {
				return nil, false, err
			}
		}
		if a.Project == "" {
			if a.Project, err = z.ask.ask(prompt{id: "project", kind: pInput, title: "Project name", help: "Lowercase letters, digits, - and _ (acme, home-lab).", validate: func(s string) error {
				if err := workspace.ValidName("project", s); err != nil {
					return err
				}
				if _, err := z.ws.Project(s); err == nil {
					return fmt.Errorf("project %s exists; pick it from the list instead", s)
				}
				return nil
			}}); err != nil {
				return nil, false, err
			}
			if a.Description, err = z.ask.ask(prompt{id: "project.description", kind: pInput, title: "What is it? (optional)", value: a.Description}); err != nil {
				return nil, false, err
			}
			def := filepath.Join(z.ws.Root, "projects", a.Project)
			where, err := z.ask.ask(prompt{id: "project.storage", kind: pSelect, title: "Where should nav keep this project's inventories, maps and baselines?", value: "state", options: []module.Choice{
				{Value: "state", Label: "with nav's other data (" + def + ")"},
				{Value: "dir", Label: "in a folder of its own (an encrypted volume for this customer, say)"},
			}})
			if err != nil {
				return nil, false, err
			}
			if where == "dir" {
				if a.Dir, err = z.ask.ask(prompt{id: "project.dir", kind: pInput, title: "Folder", validate: nonEmpty}); err != nil {
					return nil, false, err
				}
				a.Dir = expandTilde(a.Dir)
			}
		}
	}
	if err := workspace.ValidName("project", a.Project); err != nil {
		return nil, false, fmt.Errorf("project: %w", err)
	}
	p, err := z.ws.Project(a.Project)
	newProject := errors.Is(err, workspace.ErrNotFound)
	switch {
	case newProject:
		p = &workspace.Project{Name: a.Project, Description: a.Description, Dir: a.Dir, SharedKeyring: a.SharedKeyring}
	case err != nil:
		return nil, false, err
	}
	if z.interactive() {
		def := workspace.DefaultSite
		if !newProject {
			def = ""
		}
		if a.Site, err = z.ask.ask(prompt{id: "site", kind: pInput, title: "Site name", help: "A location or network of " + a.Project + " (hq, dc1, branch-2).", value: cmpOr(a.Site, def), validate: func(s string) error {
			if err := workspace.ValidName("site", s); err != nil {
				return err
			}
			if !newProject {
				if _, err := z.ws.Site(p, s); err == nil {
					return fmt.Errorf("site %s exists; nav site edit %s changes it", s, s)
				}
			}
			return nil
		}}); err != nil {
			return nil, false, err
		}
		if a.SiteNote, err = z.ask.ask(prompt{id: "site.description", kind: pInput, title: "Site description (optional)", value: a.SiteNote}); err != nil {
			return nil, false, err
		}
	}
	if a.Site == "" {
		a.Site = workspace.DefaultSite
	}
	if err := workspace.ValidName("site", a.Site); err != nil {
		return nil, false, fmt.Errorf("site: %w", err)
	}
	if !newProject {
		if _, err := z.ws.Site(p, a.Site); err == nil {
			return nil, false, fmt.Errorf("site %s/%s already exists; nav init --edit --project %s --site %s changes it", p.Name, a.Site, p.Name, a.Site)
		}
	}
	if a.Network == "" {
		a.Network = "default"
	}
	return p, newProject, nil
}

func labelNote(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// profiles builds the access profiles of the ticked device types.
func (z *wizard) profiles() ([]inventory.NamedProfile, error) {
	var out []inventory.NamedProfile
	for _, s := range z.ticked() {
		d := z.a.Devices[s.Type]
		p, err := setup.BuildProfile(s, d.Values)
		if err != nil {
			return nil, err
		}
		out = append(out, inventory.NamedProfile{Name: d.ProfileName(s.Type), Profile: p, Comment: s.Title + " " + inventory.NavNote + ": " + s.Description + "."})
	}
	return out, nil
}

// profileText sums up a profile on one line.
func profileText(p inventory.Profile) string {
	var parts []string
	if p.Transport != "" {
		parts = append(parts, p.Transport)
	}
	if p.User != "" {
		parts = append(parts, "user "+p.User)
	}
	if p.Credentials != "" {
		parts = append(parts, "login "+p.Credentials)
	}
	if p.BecomeCredentials != "" {
		parts = append(parts, "sudo "+p.BecomeCredentials)
	}
	if v, ok := p.Vars["snmp_version"]; ok {
		parts = append(parts, "snmp v"+fmt.Sprint(v))
	}
	if p.Discover {
		parts = append(parts, "discover")
	}
	return strings.Join(parts, ", ")
}

// writeFile replaces path atomically, keeping its mode (0600 for a new
// file). A symlink is followed, so the file it points at is replaced and
// the link stays a link.
func writeFile(path string, b []byte) (err error) {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A temp file of its own in the same directory: two runs never share
	// one, and the rename stays on one file system.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.nav-tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// CreateTemp makes it 0600; widen it to the old file's mode only now
	// (on Windows this sets just the read-only flag).
	if err := os.Chmod(f.Name(), mode); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
