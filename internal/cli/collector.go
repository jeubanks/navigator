package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeubanks/navigator/internal/version"
	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/builds"
	"github.com/jeubanks/navigator/pkg/output"
)

func newCollectorCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "collector",
		Short: "Manage the nav-collector builds nav can push to Linux targets",
		Long: `nav-collector is the short-lived helper nav copies to a Linux target, runs
once and removes (collector_push: true; see docs/remote-collector.md).
Release builds of nav embed it for linux amd64 and arm64. ppc64le (IBM
Power) comes in the release's signed collector pack, with the other two:
nav collector fetch downloads it, and nav collector import
loads one copied in by hand, for sites with no internet. Packs are
verified offline against the signing key built into nav, and verified
again from the cache every time a build is used. Hosts on other CPUs
(32-bit ARM, 386, RISC-V, s390x) are read over plain SSH only.`,
		Annotations: map[string]string{noScopeAnnotation: "true"},
	}
	cmd.AddCommand(newCollectorListCmd(o), newCollectorImportCmd(o), newCollectorFetchCmd(o), newCollectorVerifyCmd(o))
	return cmd
}

func newCollectorListCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the embedded and cached collector builds",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var rows [][]string
			type row struct {
				Source, Version, Arch string
				Size                  int64
				SHA256, Status        string
			}
			var data []row
			addManifest := func(src string, m builds.Manifest, status string) {
				archs := make([]string, 0, len(m.Files))
				for a := range m.Files {
					archs = append(archs, a)
				}
				sort.Strings(archs)
				for _, a := range archs {
					f := m.Files[a]
					data = append(data, row{src, m.Version, a, f.Size, f.SHA256, status})
					rows = append(rows, []string{src, m.Version, "linux/" + a, fmt.Sprintf("%.1f MB", float64(f.Size)/1e6), f.SHA256[:16], status})
				}
			}
			if m, _, ok := builds.Embedded(); ok {
				addManifest("embedded", m, "ok")
			} else {
				rows = append(rows, []string{"embedded", "-", "-", "-", "-", "none (built without collectors; make build embeds them)"})
			}
			cache, err := collector.CacheDir()
			if err != nil {
				return err
			}
			pub, keyErr := collector.PublicKey()
			entries, _ := os.ReadDir(cache)
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				status := "ok"
				var m builds.Manifest
				if keyErr != nil {
					status = keyErr.Error()
				} else if m, _, err = collector.Cached(cache, e.Name(), pub); err != nil {
					status = err.Error()
				}
				if m.Version == "" {
					rows = append(rows, []string{"cache", e.Name(), "-", "-", "-", status})
					continue
				}
				addManifest("cache", m, status)
			}
			return o.render(cmd.OutOrStdout(), output.TableData{Head: []string{"source", "version", "platform", "size", "sha256", "status"}, Body: rows, Data: data})
		},
	}
}

func newCollectorImportCmd(*options) *cobra.Command {
	return &cobra.Command{
		Use:   "import <pack.tar.gz>",
		Short: "Verify a collector pack and add it to the cache",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pub, err := collector.PublicKey()
			if err != nil {
				return err
			}
			cache, err := collector.CacheDir()
			if err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			m, err := collector.Import(f, cache, pub)
			if err != nil {
				return err
			}
			return reportPack(cmd, m, cache)
		},
	}
}

func reportPack(cmd *cobra.Command, m builds.Manifest, cache string) error {
	archs := make([]string, 0, len(m.Files))
	for a := range m.Files {
		archs = append(archs, a)
	}
	sort.Strings(archs)
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "imported nav-collector %s for linux/%s into %s\n", m.Version, strings.Join(archs, ", linux/"), cache)
	return err
}

func newCollectorFetchCmd(*options) *cobra.Command {
	var ver, url string
	cmd := &cobra.Command{
		Use:   "fetch",
		Short: "Download this nav's collector pack from its GitHub release, verify it and cache it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ver == "" {
				ver = version.Version
			}
			if ver == "" || ver == "dev" {
				return errors.New("a development build has no release pack; give --version")
			}
			pub, err := collector.PublicKey()
			if err != nil {
				return err
			}
			cache, err := collector.CacheDir()
			if err != nil {
				return err
			}
			m, err := collector.Fetch(cmd.Context(), url, ver, cache, pub)
			if err != nil {
				return err
			}
			return reportPack(cmd, m, cache)
		},
	}
	cmd.Flags().StringVar(&ver, "version", "", "release version (default this nav's)")
	cmd.Flags().StringVar(&url, "url", "", "where to fetch from, {version} replaced (default "+collector.DefaultPackURL+")")
	return cmd
}

func newCollectorVerifyCmd(*options) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check the embedded builds and every cached pack again",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var failed []string
			if m, _, ok := builds.Embedded(); ok {
				for a := range m.Files {
					if _, err := collector.Lookup(a, "", ""); err != nil {
						failed = append(failed, "embedded linux/"+a+": "+err.Error())
					}
				}
			}
			cache, err := collector.CacheDir()
			if err != nil {
				return err
			}
			pub, keyErr := collector.PublicKey()
			entries, _ := os.ReadDir(cache)
			n := 0
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				n++
				if keyErr != nil {
					failed = append(failed, "cache "+e.Name()+": "+keyErr.Error())
				} else if _, _, err := collector.Cached(cache, e.Name(), pub); err != nil {
					failed = append(failed, "cache "+e.Name()+": "+err.Error())
				}
			}
			if len(failed) > 0 {
				return errors.New(strings.Join(failed, "\n"))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "embedded builds and %d cached pack(s) verify\n", n)
			return err
		},
	}
}
