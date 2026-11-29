package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// AppendTargets adds targets to the end of the targets list of an
// inventory file and returns the new file. The rest of the file is kept
// byte for byte, comments and alignment included: the new entries are
// written as text at the list's indentation, each after its comment
// lines. The result is parsed again, so a broken edit is never returned.
func AppendTargets(src []byte, targets []Target, comments [][]string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	// A file saved with CRLF (Windows editors) gets CRLF on the new lines
	// too, so it does not end up with mixed line endings.
	nl := "\n"
	if bytes.Contains(src, []byte("\r\n")) {
		nl = "\r\n"
	}
	lines := strings.SplitAfter(string(src), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	indent := "  "
	insert := len(lines) // line index to insert before
	header := ""
	var root *yaml.Node
	if len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	if root == nil || root.Kind != yaml.MappingNode {
		if len(bytes.TrimSpace(src)) > 0 {
			return nil, errors.New("inventory is not a YAML mapping")
		}
		header = "targets:\n"
	} else {
		k := -1
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "targets" {
				k = i
			}
		}
		switch {
		case k < 0:
			header = "\ntargets:\n"
		default:
			seq := root.Content[k+1]
			switch {
			case seq.Kind == yaml.SequenceNode && seq.Style&yaml.FlowStyle != 0:
				if len(seq.Content) > 0 {
					return nil, errors.New("targets is a flow list ([...]); add the new targets by hand")
				}
				return nil, errors.New("targets is an empty flow list ([]); make it a block list first")
			case seq.Kind == yaml.SequenceNode:
				if len(seq.Content) > 0 {
					indent = strings.Repeat(" ", max(seq.Column-1, 0))
				}
			case seq.Kind == yaml.ScalarNode && seq.Tag == "!!null":
				// "targets:" with nothing under it.
			default:
				return nil, errors.New("targets is not a list")
			}
			if k+2 < len(root.Content) {
				next := root.Content[k+2]
				insert = next.Line - 1
				// Comment and blank lines just above the next key stay
				// with it.
				for insert > 0 {
					l := strings.TrimSpace(lines[insert-1])
					if l != "" && !strings.HasPrefix(l, "#") {
						break
					}
					insert--
				}
			}
		}
	}
	var b strings.Builder
	b.WriteString(header)
	for i, t := range targets {
		var c []string
		if i < len(comments) {
			c = comments[i]
		}
		b.WriteString(renderTarget(t, c, indent))
	}
	out := slices.Clone(lines[:insert])
	if n := len(out); n > 0 && !strings.HasSuffix(out[n-1], "\n") {
		out[n-1] += nl
	}
	if n := len(out); n > 0 && strings.TrimSpace(out[n-1]) != "" && strings.TrimSpace(out[n-1]) != "targets:" && header == "" {
		out = append(out, nl)
	}
	out = append(out, strings.ReplaceAll(b.String(), "\n", nl))
	if insert < len(lines) {
		if strings.TrimSpace(lines[insert]) != "" {
			out = append(out, nl)
		}
		out = append(out, lines[insert:]...)
	}
	res := []byte(strings.Join(out, ""))
	if _, err := Parse(res); err != nil {
		return nil, fmt.Errorf("edited inventory does not parse (%w); nothing written", err)
	}
	return res, nil
}

// commentText makes c safe to write after "# " on one line. Comments
// can carry text a device sent over the network (an MNDP board name, an
// SNMP sysDescr); a line break in it would end the comment and let the
// rest be read as YAML, a whole extra target included. Every control
// character and every character YAML or a terminal treats as a line
// break becomes a space.
func commentText(c string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\ufeff' {
			return ' '
		}
		return r
	}, c)
}

// renderTarget writes one target as a block list item.
func renderTarget(t Target, comments []string, indent string) string {
	var b strings.Builder
	in := indent + "  "
	for _, c := range comments {
		b.WriteString(indent + "# " + commentText(c) + "\n")
	}
	field := func(k, v string) {
		if v != "" {
			b.WriteString(in + k + ": " + scalar(v) + "\n")
		}
	}
	b.WriteString(indent + "- name: " + scalar(t.Name) + "\n")
	field("kind", string(t.Kind))
	field("platform", t.Platform)
	field("address", t.Address)
	if t.Port != 0 {
		b.WriteString(in + "port: " + fmt.Sprint(t.Port) + "\n")
	}
	field("transport", t.Transport)
	if len(t.Access) > 0 {
		as := make([]string, len(t.Access))
		for i, a := range t.Access {
			as[i] = scalar(a)
		}
		b.WriteString(in + "access: [" + strings.Join(as, ", ") + "]\n")
	}
	field("user", t.User)
	switch o := t.Origins["credentials"]; {
	case t.Credentials != "":
		field("credentials", t.Credentials)
	case strings.HasPrefix(o, "access "):
		b.WriteString(in + "# credentials: from " + o + "\n")
	default:
		b.WriteString(in + "# credentials: keyring:<name>   # nav has not logged in; set before use\n")
	}
	if t.BecomeCredentials != "" {
		field("become_credentials", t.BecomeCredentials)
	}
	if len(t.Groups) > 0 {
		gs := make([]string, len(t.Groups))
		for i, g := range t.Groups {
			gs[i] = scalar(g)
		}
		b.WriteString(in + "groups: [" + strings.Join(gs, ", ") + "]\n")
	}
	if len(t.Labels) > 0 {
		keys := make([]string, 0, len(t.Labels))
		for k := range t.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		kv := make([]string, len(keys))
		for i, k := range keys {
			kv[i] = scalar(k) + ": " + scalar(t.Labels[k])
		}
		b.WriteString(in + "labels: {" + strings.Join(kv, ", ") + "}\n")
	}
	return b.String()
}

// scalar writes s as a YAML scalar, quoted when it would not read back as
// the same string (or would break a flow collection).
func scalar(s string) string {
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(s), &n); err == nil && len(n.Content) == 1 {
		c := n.Content[0]
		if c.Kind == yaml.ScalarNode && c.Tag == "!!str" && c.Value == s && plainSafe(s) {
			return s
		}
	}
	return fmt.Sprintf("%q", s)
}

// plainSafe reports whether s can stay unquoted in block and flow
// context alike: a colon or hash is fine inside a word (keyring:x,
// file:~/.ssh/id), not where YAML would read a key or a comment.
func plainSafe(s string) bool {
	if strings.ContainsAny(s, ",[]{}\"'") || strings.Contains(s, ": ") || strings.Contains(s, " #") ||
		strings.HasSuffix(s, ":") || strings.HasPrefix(s, "#") {
		return false
	}
	return true
}
