package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/output"
	"github.com/jeubanks/navigator/pkg/workspace"
)

type projectRow struct {
	workspace.Project `yaml:",inline"`
	Current           bool     `json:"current" yaml:"current"`
	Sites             []string `json:"sites" yaml:"sites"`
	DataDir           string   `json:"data_dir" yaml:"data_dir"`
}

func newProjectCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "project",
		Aliases: []string{"projects"},
		Short:   "Keep customers apart: projects with their own sites, inventories, maps and baselines",
		Long: `A project is a customer or engagement; it holds one or more sites. Each
site has its own inventory, saved maps, saved runs and baselines, in a
directory of its own under the state directory, and each project reads
keyring:<name> passwords from its own keyring service
("navigator/<project>"), so nothing crosses from one customer to another.

Commands work in the project and site chosen by --project and --site, then
$NAVIGATOR_PROJECT and $NAVIGATOR_SITE, then nav project use. With none,
nav works as before: ./navigator.yaml (or -i) and data straight under the
state directory (the default project).`,
		Example: `  nav project add acme --description "ACME Corp" --import ./navigator.yaml --use
  nav site add branch-2 --use
  nav project use acme --site hq
  nav project show
  nav --project globex check
  nav project use --none`,
		Annotations: map[string]string{noScopeAnnotation: "1"},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List projects; * marks the current one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ws, err := o.workspace()
			if err != nil {
				return err
			}
			ps, err := ws.Projects()
			if err != nil {
				return err
			}
			cur, _ := ws.Context()
			data := []projectRow{}
			var rows [][]string
			for _, p := range ps {
				sites, err := ws.Sites(&p)
				if err != nil {
					return err
				}
				names := workspace.Names(sites, func(s workspace.Site) string { return s.Name })
				row := projectRow{Project: p, Current: p.Name == cur.Project, Sites: names, DataDir: ws.DataDir(&p)}
				data = append(data, row)
				mark := ""
				if row.Current {
					mark = "*"
				}
				rows = append(rows, []string{mark, p.Name, strconv.Itoa(len(names)), p.DefaultSite, p.Description, row.DataDir})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"", "project", "sites", "default site", "description", "data"},
				Body: rows,
				Data: data,
			})
		},
	}

	var add struct {
		description, dir, site, inventory, imp string
		use, sharedKeyring                     bool
	}
	addCmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Create a project with its first site",
		Long: `Add creates a project and its first site (--site, default "default").
The site's inventory is its own navigator.yaml: --import copies an existing
inventory file in, --inventory points at one kept elsewhere (a git
checkout, say), and with neither the site starts empty (nav discover
--range <cidr> --write writes one). --dir keeps the project's data
outside the state directory, for example on an encrypted volume.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, err := o.workspace()
			if err != nil {
				return err
			}
			inv, err := importInventory(add.imp, add.inventory)
			if err != nil {
				return err
			}
			p := workspace.Project{Name: args[0], Description: add.description, Dir: add.dir, SharedKeyring: add.sharedKeyring}
			site := workspace.Site{Name: add.site, Inventory: add.inventory}
			if err := ws.AddProject(p, site, inv); err != nil {
				return err
			}
			created, err := ws.Project(p.Name)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "created project %s with site %s in %s\n", created.Name, created.DefaultSite, ws.SiteDir(created, created.DefaultSite))
			if add.use {
				if err := ws.SetContext(workspace.Context{Project: created.Name, Site: created.DefaultSite}); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(w, "now using %s/%s\n", created.Name, created.DefaultSite)
			}
			return nil
		},
	}
	f := addCmd.Flags()
	f.StringVar(&add.description, "description", "", "what the project is")
	f.StringVar(&add.dir, "dir", "", "keep the project's data in this directory instead of the state directory")
	f.StringVar(&add.site, "site", workspace.DefaultSite, "name of the first site")
	f.StringVar(&add.inventory, "inventory", "", "use this inventory file in place (not copied)")
	f.StringVar(&add.imp, "import", "", "copy this inventory file in as the site's navigator.yaml")
	f.BoolVar(&add.use, "use", false, "make the new project current")
	f.BoolVar(&add.sharedKeyring, "shared-keyring", false, `read keyring:<name> from the shared "navigator" keyring service, not the project's own`)

	var useSite string
	var none bool
	use := &cobra.Command{
		Use:   "use [<name>]",
		Short: "Make a project (and site) current for later commands",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, err := o.workspace()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if none {
				if len(args) > 0 {
					return errors.New("--none takes no project name")
				}
				if err := ws.SetContext(workspace.Context{}); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(w, "now using the default project (./navigator.yaml or -i)")
				return nil
			}
			if len(args) == 0 {
				return errors.New("name a project, or pass --none for the default project")
			}
			sc, err := ws.Resolve(args[0], useSite, workspace.SourceContext)
			if err != nil {
				return err
			}
			if err := ws.SetContext(workspace.Context{Project: sc.Project, Site: sc.Site}); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(w, "now using %s\n", sc.Label())
			return nil
		},
	}
	use.Flags().StringVar(&useSite, "site", "", "site to use (default the project's default site)")
	use.Flags().BoolVar(&none, "none", false, "go back to the default project")

	show := &cobra.Command{
		Use:     "show",
		Aliases: []string{"current"},
		Short:   "Show the project and site this command line would work in",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sc, err := o.currentScope()
			if err != nil {
				return err
			}
			inv := o.inventoryFile()
			if inv == "" {
				inv = "(none: " + o.newInventoryPath() + ")"
			}
			src := string(sc.Source)
			if src == "" {
				src = "-"
			}
			rows := [][]string{
				{"project", dash(sc.Project)},
				{"site", dash(sc.Site)},
				{"selected by", src},
				{"inventory", inv},
				{"data", sc.DataDir},
				{"keyring service", sc.KeyringService},
			}
			if sc.Default() {
				rows[0][1] = "(default)"
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"setting", "value"}, Body: rows, Data: sc})
		},
	}

	var yes bool
	remove := &cobra.Command{
		Use:   "remove <name>",
		Short: "Delete a project and everything saved in it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !yes {
				return fmt.Errorf("this deletes project %s with its sites, inventories it holds, maps, runs and baselines; pass --yes to go ahead", args[0])
			}
			ws, err := o.workspace()
			if err != nil {
				return err
			}
			left, err := ws.RemoveProject(args[0])
			if err != nil {
				return err
			}
			if cur, _ := ws.Context(); cur.Project == args[0] {
				_ = ws.SetContext(workspace.Context{})
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "removed project %s\n", args[0])
			if left != "" {
				_, _ = fmt.Fprintf(w, "its data directory %s was left in place; delete it yourself if you no longer need it\n", left)
			}
			return nil
		},
	}
	remove.Flags().BoolVar(&yes, "yes", false, "delete without stopping to warn")

	cmd.AddCommand(list, addCmd, use, show, remove, editCmd(o, "edit [<name>]", "Change a project's site step by step (nav init --edit)", false))
	return cmd
}

func newSiteCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "site",
		Aliases: []string{"sites"},
		Short:   "Manage the sites of the current project (or --project)",
		Example: `  nav site list
  nav site add branch-2 --import ./branch2.yaml
  nav site use branch-2
  nav --site hq map`,
		Annotations: map[string]string{noScopeAnnotation: "1"},
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the project's sites; * marks the current one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ws, p, err := o.selectedProject()
			if err != nil {
				return err
			}
			sites, err := ws.Sites(p)
			if err != nil {
				return err
			}
			cur, _ := ws.Context()
			if sites == nil {
				sites = []workspace.Site{}
			}
			var rows [][]string
			for _, s := range sites {
				mark := ""
				if cur.Project == p.Name && (cur.Site == s.Name || cur.Site == "" && s.Name == p.DefaultSite) {
					mark = "*"
				}
				def := ""
				if s.Name == p.DefaultSite {
					def = "yes"
				}
				inv := s.Inventory
				if inv == "" {
					inv = workspace.InventoryFile
				}
				rows = append(rows, []string{mark, p.Name, s.Name, def, inv, s.Description})
			}
			return o.render(cmd.OutOrStdout(), output.TableData{
				Head: []string{"", "project", "site", "default", "inventory", "description"},
				Body: rows,
				Data: sites,
			})
		},
	}

	var add struct {
		description, inventory, imp string
		use                         bool
	}
	addCmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add a site to the project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, p, err := o.selectedProject()
			if err != nil {
				return err
			}
			inv, err := importInventory(add.imp, add.inventory)
			if err != nil {
				return err
			}
			if err := ws.AddSite(p, workspace.Site{Name: args[0], Description: add.description, Inventory: add.inventory}, inv); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "created site %s/%s in %s\n", p.Name, args[0], ws.SiteDir(p, args[0]))
			if add.use {
				if err := ws.SetContext(workspace.Context{Project: p.Name, Site: args[0]}); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(w, "now using %s/%s\n", p.Name, args[0])
			}
			return nil
		},
	}
	f := addCmd.Flags()
	f.StringVar(&add.description, "description", "", "what the site is")
	f.StringVar(&add.inventory, "inventory", "", "use this inventory file in place (not copied)")
	f.StringVar(&add.imp, "import", "", "copy this inventory file in as the site's navigator.yaml")
	f.BoolVar(&add.use, "use", false, "make the new site current")

	use := &cobra.Command{
		Use:   "use <name>",
		Short: "Make a site of the project current",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, p, err := o.selectedProject()
			if err != nil {
				return err
			}
			if _, err := ws.Site(p, args[0]); err != nil {
				return err
			}
			if err := ws.SetContext(workspace.Context{Project: p.Name, Site: args[0]}); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "now using %s/%s\n", p.Name, args[0])
			return nil
		},
	}

	def := &cobra.Command{
		Use:   "default <name>",
		Short: "Set the site used when none is named",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, p, err := o.selectedProject()
			if err != nil {
				return err
			}
			if _, err := ws.Site(p, args[0]); err != nil {
				return err
			}
			p.DefaultSite = args[0]
			if err := ws.SaveProject(p); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "default site of %s is now %s\n", p.Name, args[0])
			return nil
		},
	}

	var yes bool
	remove := &cobra.Command{
		Use:   "remove <name>",
		Short: "Delete a site and everything saved in it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ws, p, err := o.selectedProject()
			if err != nil {
				return err
			}
			if !yes {
				return fmt.Errorf("this deletes site %s/%s with its inventory, maps, runs and baselines; pass --yes to go ahead", p.Name, args[0])
			}
			if err := ws.RemoveSite(p, args[0]); err != nil {
				return err
			}
			if cur, _ := ws.Context(); cur.Project == p.Name && cur.Site == args[0] {
				_ = ws.SetContext(workspace.Context{Project: p.Name})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "removed site %s/%s\n", p.Name, args[0])
			return nil
		},
	}
	remove.Flags().BoolVar(&yes, "yes", false, "delete without stopping to warn")

	cmd.AddCommand(list, addCmd, use, def, remove, editCmd(o, "edit [<name>]", "Change a site step by step (nav init --edit)", true))
	return cmd
}

// selectedProject is the project of --project, $NAVIGATOR_PROJECT or the
// saved context, for the site commands. It does not need the site to
// exist.
func (o *options) selectedProject() (*workspace.Workspace, *workspace.Project, error) {
	ws, err := o.workspace()
	if err != nil {
		return nil, nil, err
	}
	name := o.projectFlag
	if name == "" {
		name = os.Getenv("NAVIGATOR_PROJECT")
	}
	if name == "" {
		c, err := ws.Context()
		if err != nil {
			return nil, nil, err
		}
		name = c.Project
	}
	if name == "" {
		return nil, nil, errors.New("no project selected: pass --project, or nav project use <name> (nav project add <name> creates one)")
	}
	p, err := ws.Project(name)
	return ws, p, err
}

// importInventory reads and validates the file --import names. Only one
// of --import and --inventory may be given; --inventory is validated too.
func importInventory(imp, inPlace string) ([]byte, error) {
	if imp != "" && inPlace != "" {
		return nil, errors.New("--import copies an inventory and --inventory uses one in place: pick one")
	}
	path := imp
	if path == "" {
		path = inPlace
	}
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if _, err := inventory.Parse(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if imp == "" {
		return nil, nil
	}
	return b, nil
}
