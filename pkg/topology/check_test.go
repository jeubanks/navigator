package topology

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestReferenceTopologies builds each directory under
// testdata/reference from its observations.yaml and compares the topology
// checks with checks.golden (go test ./pkg/topology -update rewrites
// them).
func TestReferenceTopologies(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "reference", "*"))
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no reference topologies: %v", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join(dir, "observations.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var obs []*Observations
			if err := yaml.Unmarshal(b, &obs); err != nil {
				t.Fatal(err)
			}
			s := Build(obs, BuildOptions{Network: filepath.Base(dir)})
			var out bytes.Buffer
			for _, f := range Check(s, CheckOptions{}) {
				fmt.Fprintf(&out, "%-4s %-31s %-6s %s\n", f.Status, f.ID, f.Device, f.Message)
			}
			path := filepath.Join(dir, "checks.golden")
			if *update {
				if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test ./pkg/topology -update)", err)
			}
			want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
			if !bytes.Equal(out.Bytes(), want) {
				t.Errorf("checks differ (run with -update to accept):\n--- got\n%s--- want\n%s", out.Bytes(), want)
			}
		})
	}
}

func TestCheckStatusesPerScenario(t *testing.T) {
	// The golden files hold the wording; this pins the verdicts that
	// matter, so an -update cannot quietly accept a wrong one.
	want := map[string]map[string]string{
		"line":        {CheckLoop: "pass", CheckSpeed: "pass", CheckMTU: "pass", CheckVLAN: "pass", CheckNativeVLAN: "pass", CheckOneSidedNeighbor: "pass"},
		"ring-no-stp": {CheckLoop: "fail"},
		"ring-stp":    {CheckLoop: "pass"},
		"self-loop":   {CheckLoop: "fail"},
		"mismatch":    {CheckSpeed: "fail", CheckDuplex: "fail", CheckMTU: "fail", CheckVLAN: "fail", CheckNativeVLAN: "fail"},
		"lag":         {CheckLAGIncomplete: "warn"},
		"one-sided":   {CheckOneSidedNeighbor: "warn"},
	}
	for name, checks := range want {
		b, err := os.ReadFile(filepath.Join("testdata", "reference", name, "observations.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var obs []*Observations
		if err := yaml.Unmarshal(b, &obs); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range Check(Build(obs, BuildOptions{}), CheckOptions{}) {
			if rank(f.Status) > rank(got[f.ID]) {
				got[f.ID] = f.Status
			}
		}
		for id, st := range checks {
			if got[id] != st {
				t.Errorf("%s: %s = %q, want %q", name, id, got[id], st)
			}
		}
	}
}

func rank(s string) int { return map[string]int{"pass": 1, "skip": 2, "warn": 3, "fail": 4}[s] }

func TestCheckNewDevice(t *testing.T) {
	prev := Build(lab(), BuildOptions{})
	prev.FinishedAt = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	obs := lab()
	obs[0].ARP = append(obs[0].ARP, ARPEntry{IP: "10.0.0.99", MAC: "02:00:00:00:0f:01", Interface: "vlan10", Complete: true})
	cur := Build(obs, BuildOptions{})
	var news []Finding
	for _, f := range Check(cur, CheckOptions{Previous: prev}) {
		if f.ID == CheckNewDevice {
			news = append(news, f)
		}
	}
	if len(news) != 1 || news[0].Status != "warn" || !strings.Contains(news[0].Message, "10.0.0.99") {
		t.Fatalf("new-device findings = %+v", news)
	}
	for _, f := range Check(prev, CheckOptions{Previous: prev}) {
		if f.ID == CheckNewDevice && f.Status != "pass" {
			t.Errorf("same snapshot: %+v", f)
		}
	}
}

func TestFormatSpeed(t *testing.T) {
	for in, want := range map[int64]string{100_000_000: "100M", 1_000_000_000: "1G", 2_500_000_000: "2.5G", 10_000_000_000: "10G", 0: ""} {
		if got := FormatSpeed(in); got != want {
			t.Errorf("FormatSpeed(%d) = %q, want %q", in, got, want)
		}
	}
}
