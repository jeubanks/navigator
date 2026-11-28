package inventory

import (
	"fmt"
	"strings"
)

// Selection narrows the inventory to a set of targets. Empty fields match
// everything; non-empty fields are combined with AND.
type Selection struct {
	Names  []string          // match any of these names
	Groups []string          // target must be in any of these groups
	Labels map[string]string // target must have every label
	Kinds  []Kind            // match any of these kinds
}

// ParseLabels parses "k=v,k2=v2" into a map.
func ParseLabels(s string) (map[string]string, error) {
	out := map[string]string{}
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid label selector %q: want key=value", part)
		}
		out[k] = strings.TrimSpace(v)
	}
	return out, nil
}

// Matches reports whether t satisfies the selection.
func (s Selection) Matches(t Target) bool {
	if len(s.Names) > 0 && !contains(s.Names, t.Name) {
		return false
	}
	if len(s.Groups) > 0 {
		ok := false
		for _, g := range s.Groups {
			if t.InGroup(g) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for k, v := range s.Labels {
		if t.Labels[k] != v {
			return false
		}
	}
	if len(s.Kinds) > 0 {
		ok := false
		for _, k := range s.Kinds {
			if t.Kind == k {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Select returns the targets matching s, in inventory order. Names that do
// not exist in the inventory are reported as an error.
func (inv *Inventory) Select(s Selection) ([]Target, error) {
	for _, n := range s.Names {
		if inv.Find(n) == nil {
			return nil, fmt.Errorf("unknown target %q", n)
		}
	}
	var out []Target
	for _, t := range inv.Targets {
		if s.Matches(t) {
			out = append(out, t)
		}
	}
	return out, nil
}

// Find returns the named target, or nil.
func (inv *Inventory) Find(name string) *Target {
	for i := range inv.Targets {
		if inv.Targets[i].Name == name {
			return &inv.Targets[i]
		}
	}
	return nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
