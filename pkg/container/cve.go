package container

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CVESummary counts one image's known vulnerabilities from a scanner
// report. nav does not scan; it reads what Trivy or Grype wrote.
type CVESummary struct {
	Image    string         `json:"image"`
	Scanner  string         `json:"scanner"`
	Report   string         `json:"report"`
	Scanned  time.Time      `json:"scanned,omitzero"`
	Counts   map[string]int `json:"counts"`   // by severity, lowercase
	Fixable  map[string]int `json:"fixable"`  // of those, with a fixed version
	Examples []string       `json:"examples"` // a few critical or high IDs
}

// CVEIndex finds a summary by image ID or repo digest.
type CVEIndex struct {
	byKey map[string]*CVESummary
	Files int
}

// Lookup returns the summary for an image, by its ID (full or 12 digits)
// or any of its repo digests.
func (x *CVEIndex) Lookup(imageID string, digests []string) *CVESummary {
	if x == nil {
		return nil
	}
	for _, k := range append([]string{imageID}, digests...) {
		if s := x.byKey[cveKey(k)]; s != nil {
			return s
		}
	}
	return nil
}

// cveKey normalises image IDs and digests to their first 12 hex digits.
func cveKey(s string) string {
	if i := strings.LastIndex(s, "sha256:"); i >= 0 {
		s = s[i+len("sha256:"):]
	}
	if len(s) > 12 {
		s = s[:12]
	}
	return s
}

// LoadCVEReports reads every Trivy or Grype JSON report matching the
// patterns. Files that are not such reports are reported, not fatal.
func LoadCVEReports(patterns []string) (*CVEIndex, []error) {
	x := &CVEIndex{byKey: map[string]*CVESummary{}}
	var errs []error
	for _, pat := range patterns {
		files, err := filepath.Glob(pat)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, f := range files {
			s, keys, err := readCVEReport(f)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f, err))
				continue
			}
			x.Files++
			for _, k := range keys {
				if k = cveKey(k); k != "" {
					if old := x.byKey[k]; old == nil || s.Scanned.After(old.Scanned) {
						x.byKey[k] = s
					}
				}
			}
		}
	}
	return x, errs
}

type trivyReport struct {
	ArtifactName string
	CreatedAt    time.Time
	Metadata     struct {
		ImageID     string
		RepoDigests []string
	}
	Results []struct {
		Vulnerabilities []struct {
			VulnerabilityID string
			FixedVersion    string
			Severity        string
		}
	}
}

type grypeReport struct {
	Matches []struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Fix      struct {
				State string `json:"state"`
			} `json:"fix"`
		} `json:"vulnerability"`
	} `json:"matches"`
	Source struct {
		Target struct {
			UserInput   string   `json:"userInput"`
			ImageID     string   `json:"imageID"`
			RepoDigests []string `json:"repoDigests"`
		} `json:"target"`
	} `json:"source"`
	Descriptor struct {
		Name      string    `json:"name"`
		Timestamp time.Time `json:"timestamp"`
	} `json:"descriptor"`
}

func readCVEReport(path string) (*CVESummary, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	s := &CVESummary{Report: path, Counts: map[string]int{}, Fixable: map[string]int{}}
	add := func(id, sev string, fixed bool) {
		sev = strings.ToLower(sev)
		s.Counts[sev]++
		if fixed {
			s.Fixable[sev]++
		}
		if (sev == "critical" || sev == "high") && len(s.Examples) < 5 {
			s.Examples = append(s.Examples, id)
		}
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, nil, err
	}
	if _, ok := probe["matches"]; ok {
		var g grypeReport
		if err := json.Unmarshal(b, &g); err != nil {
			return nil, nil, err
		}
		s.Scanner, s.Image, s.Scanned = "grype", g.Source.Target.UserInput, g.Descriptor.Timestamp
		for _, m := range g.Matches {
			add(m.Vulnerability.ID, m.Vulnerability.Severity, m.Vulnerability.Fix.State == "fixed")
		}
		return s, append([]string{g.Source.Target.ImageID}, g.Source.Target.RepoDigests...), nil
	}
	if _, ok := probe["Results"]; ok {
		var t trivyReport
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, nil, err
		}
		s.Scanner, s.Image, s.Scanned = "trivy", t.ArtifactName, t.CreatedAt
		for _, r := range t.Results {
			for _, v := range r.Vulnerabilities {
				add(v.VulnerabilityID, v.Severity, v.FixedVersion != "")
			}
		}
		return s, append([]string{t.Metadata.ImageID}, t.Metadata.RepoDigests...), nil
	}
	return nil, nil, fmt.Errorf("not a Trivy or Grype JSON report")
}
