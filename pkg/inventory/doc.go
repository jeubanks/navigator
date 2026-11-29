package inventory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Doc is an inventory file edited as text. Every change rewrites only the
// lines it is about, so comments, blank lines, ordering and alignment
// everywhere else stay byte for byte: nav init --edit uses it to change a
// file people also edit by hand.
type Doc struct {
	lines []string
	crlf  bool
}

// NewDoc reads src. It must be a YAML mapping (or empty).
func NewDoc(src []byte) (*Doc, error) {
	s := string(src)
	d := &Doc{crlf: strings.Contains(s, "\r\n")}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s != "" {
		d.lines = strings.Split(s, "\n")
	}
	if _, err := d.root(); err != nil {
		return nil, err
	}
	return d, nil
}

// Bytes returns the file.
func (d *Doc) Bytes() []byte {
	if len(d.lines) == 0 {
		return nil
	}
	nl := "\n"
	if d.crlf {
		nl = "\r\n"
	}
	return []byte(strings.Join(d.lines, nl) + nl)
}

// root parses the current text and returns its top mapping (nil for an
// empty file).
func (d *Doc) root() (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(strings.Join(d.lines, "\n")), &doc); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	r := doc.Content[0]
	if r.Kind != yaml.MappingNode {
		if r.Kind == yaml.ScalarNode && r.Tag == "!!null" {
			return nil, nil
		}
		return nil, errors.New("inventory is not a YAML mapping")
	}
	return r, nil
}

// entry is a key found in the file: its nodes and the lines it spans.
type entry struct {
	key, val   *yaml.Node
	start, end int // lines [start, end), 0-based
	col        int // the key's indentation
}

// lookup walks path. It returns the entry of the longest prefix of path
// that exists (depth says how long; 0 is the root) and, for the root, a
// nil entry. bound is the line the found entry's parent block ends at.
func (d *Doc) lookup(path []string) (found []entry, err error) {
	r, err := d.root()
	if err != nil {
		return nil, err
	}
	node, bound := r, len(d.lines)
	for _, k := range path {
		if node == nil || node.Kind != yaml.MappingNode {
			return found, nil
		}
		i := -1
		for j := 0; j+1 < len(node.Content); j += 2 {
			if node.Content[j].Value == k {
				i = j
			}
		}
		if i < 0 {
			return found, nil
		}
		key, val := node.Content[i], node.Content[i+1]
		end := bound
		if i+2 < len(node.Content) {
			end = node.Content[i+2].Line - 1
		}
		e := entry{key: key, val: val, start: key.Line - 1, col: key.Column - 1}
		e.end = d.trimEnd(e.start, end, e.col)
		found = append(found, e)
		node, bound = val, e.end
	}
	return found, nil
}

// trimEnd backs end up over the blank lines and the comments at or left
// of col that close a block: they head what follows.
func (d *Doc) trimEnd(start, end, col int) int {
	for end > start+1 {
		l := d.lines[end-1]
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") && indent(l) <= col {
			end--
			continue
		}
		break
	}
	return end
}

func indent(l string) int {
	return len(l) - len(strings.TrimLeft(l, " "))
}

// Has reports whether path exists.
func (d *Doc) Has(path ...string) bool {
	f, err := d.lookup(path)
	return err == nil && len(f) == len(path)
}

// Set sets the value at path to raw, a YAML scalar or flow collection
// ("ssh", "[10.0.0.0/24]", "{platform: linux}"), creating the mappings
// above it. A value on one line is replaced in place, keeping its line
// comment; an option that is commented out ("# key: ...") is uncommented
// instead of added again.
func (d *Doc) Set(path []string, raw string) error {
	if len(path) == 0 {
		return errors.New("set: empty path")
	}
	f, err := d.lookup(path)
	if err != nil {
		return err
	}
	if len(f) == len(path) {
		e := f[len(f)-1]
		if e.val.Line == e.key.Line && (e.val.Kind == yaml.ScalarNode || e.val.Style&yaml.FlowStyle != 0) && e.end == e.start+1 {
			d.lines[e.start] = replaceValue(d.lines[e.start], e.col, path[len(path)-1], raw, e.val.LineComment+e.key.LineComment)
			return d.check()
		}
	}
	return d.SetBlock(path, path[len(path)-1]+": "+raw)
}

// SetBlock puts block, YAML text for one key written from column 0 (its
// first line is "<last key of path>:..."), at path: in place of the
// entry that is there, else after the last entry of the mapping above,
// creating that mapping when needed.
func (d *Doc) SetBlock(path []string, block string) error {
	if len(path) == 0 {
		return errors.New("set: empty path")
	}
	block = strings.TrimRight(block, "\n")
	f, err := d.lookup(path)
	if err != nil {
		return err
	}
	if len(f) == len(path) {
		e := f[len(f)-1]
		d.splice(e.start, e.end, reindent(block, e.col))
		return d.check()
	}
	depth := len(f)
	// A flow mapping above is rewritten as a block, then walked again.
	if depth > 0 && f[depth-1].val.Kind == yaml.MappingNode && f[depth-1].val.Style&yaml.FlowStyle != 0 {
		if err := d.unflow(f[depth-1]); err != nil {
			return err
		}
		return d.SetBlock(path, block)
	}
	if depth > 0 && f[depth-1].val.Kind != yaml.MappingNode && !isNull(f[depth-1].val) {
		return fmt.Errorf("%s is not a mapping", strings.Join(path[:depth], "."))
	}
	// Wrap the block in the keys that are missing above it.
	lines := strings.Split(block, "\n")
	for i := len(path) - 2; i >= depth; i-- {
		for j := range lines {
			lines[j] = "  " + lines[j]
		}
		lines = append([]string{path[i] + ":"}, lines...)
	}
	if depth == 0 {
		d.insertRoot(path[0], lines)
		return d.check()
	}
	parent := f[depth-1]
	col := parent.col + 2
	if parent.val.Kind == yaml.MappingNode && len(parent.val.Content) > 0 {
		col = parent.val.Content[0].Column - 1
	}
	// An option commented out at this level is replaced, not repeated.
	if len(lines) == 1 {
		if at := d.commented(parent.start+1, parent.end, col, path[depth]); at >= 0 {
			d.lines[at] = uncomment(d.lines[at], col, lines[0])
			return d.check()
		}
	}
	text := reindent(strings.Join(lines, "\n"), col)
	at := parent.end
	if parent.val.Kind == yaml.MappingNode && len(parent.val.Content) >= 2 {
		// Right after the last entry, not after comments that close
		// the mapping; spaced like the entries are.
		kids := parent.val.Content
		last, err := d.lookup(append(slices.Clone(path[:depth]), kids[len(kids)-2].Value))
		if err != nil {
			return err
		}
		at = last[len(last)-1].end
		if at < len(d.lines) && strings.TrimSpace(d.lines[at]) == "" && at-last[len(last)-1].start > 1 {
			text = append([]string{""}, text...)
		}
	}
	d.splice(at, at, text)
	return d.check()
}

// NavNote marks the comment nav writes above an entry it adds, so the
// comment goes when the entry does.
const NavNote = "(nav init)"

// Delete removes the entry at path and everything under it, with the
// comment nav wrote above it (NavNote). A missing entry is not an error.
func (d *Doc) Delete(path ...string) error {
	f, err := d.lookup(path)
	if err != nil || len(f) < len(path) {
		return err
	}
	e := f[len(f)-1]
	start := e.start
	// The note nav wrote above the entry goes with it. Other comments
	// stay: they may be about more than this entry.
	for start > 0 {
		l := d.lines[start-1]
		if !strings.HasPrefix(strings.TrimSpace(l), "#") || indent(l) != e.col || !strings.Contains(l, NavNote) {
			break
		}
		start--
	}
	end := e.end
	// Two blank lines would be left where one was: keep one.
	if start > 0 && strings.TrimSpace(d.lines[start-1]) == "" && (end == len(d.lines) || strings.TrimSpace(d.lines[end]) == "") {
		start--
	}
	d.splice(start, end, nil)
	return d.check()
}

// CommentOut turns the entry at path into comment lines, so the option
// stays listed (unused) in the file. A missing entry is not an error.
func (d *Doc) CommentOut(path ...string) error {
	f, err := d.lookup(path)
	if err != nil || len(f) < len(path) {
		return err
	}
	e := f[len(f)-1]
	for i := e.start; i < e.end; i++ {
		l := d.lines[i]
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		at := min(e.col, indent(l))
		d.lines[i] = l[:at] + "# " + l[at:]
	}
	return d.check()
}

// RemoveTargets deletes the targets with these names, with the comment
// lines nav wrote above them ("Added by nav ..."). It returns the names
// it removed.
func (d *Doc) RemoveTargets(names []string) ([]string, error) {
	var removed []string
	for {
		f, err := d.lookup([]string{"targets"})
		if err != nil {
			return removed, err
		}
		if len(f) == 0 || f[0].val.Kind != yaml.SequenceNode {
			return removed, nil
		}
		seq, bound := f[0].val, f[0].end
		hit := -1
		for i, it := range seq.Content {
			if it.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(it.Content); j += 2 {
				if it.Content[j].Value == "name" && slices.Contains(names, it.Content[j+1].Value) && !slices.Contains(removed, it.Content[j+1].Value) {
					hit = i
					removed = append(removed, it.Content[j+1].Value)
				}
			}
			if hit >= 0 {
				break
			}
		}
		if hit < 0 {
			return removed, nil
		}
		it := seq.Content[hit]
		start := it.Line - 1
		col := indent(d.lines[start])
		end := bound
		if hit+1 < len(seq.Content) {
			end = seq.Content[hit+1].Line - 1
		}
		end = d.trimEnd(start, end, col)
		for start > 0 {
			t := strings.TrimSpace(d.lines[start-1])
			if strings.HasPrefix(t, "# Added by nav") || strings.HasPrefix(t, "# Sweep:") {
				start--
				continue
			}
			break
		}
		d.splice(start, end, nil)
		if err := d.check(); err != nil {
			return removed, err
		}
	}
}

func (d *Doc) splice(start, end int, text []string) {
	out := slices.Clone(d.lines[:start])
	out = append(out, text...)
	d.lines = append(out, d.lines[end:]...)
}

// check makes sure the text still parses as YAML.
func (d *Doc) check() error {
	_, err := d.root()
	return err
}

// rootOrder is where nav puts the top-level keys it adds.
var rootOrder = []string{"defaults", "access", "targets", "discovery", "drift"}

// insertRoot adds a top-level key before the first existing key that
// comes after it in rootOrder (with the comments just above that key),
// else at the end.
func (d *Doc) insertRoot(key string, lines []string) {
	r, _ := d.root()
	at := len(d.lines)
	if r != nil {
		after := slices.Index(rootOrder, key)
		for i := 0; i+1 < len(r.Content) && after >= 0; i += 2 {
			if o := slices.Index(rootOrder, r.Content[i].Value); o > after {
				at = r.Content[i].Line - 1
				for at > 0 {
					t := strings.TrimSpace(d.lines[at-1])
					if t != "" && !strings.HasPrefix(t, "#") {
						break
					}
					at--
				}
				break
			}
		}
	}
	if at == len(d.lines) {
		// No key follows: put it where the file shows it commented out.
		for i, l := range d.lines {
			if strings.HasPrefix(l, "# "+key+":") {
				d.splice(i, i, lines)
				return
			}
		}
	}
	text := slices.Clone(lines)
	if at > 0 && strings.TrimSpace(d.lines[at-1]) != "" {
		text = append([]string{""}, text...)
	}
	if at < len(d.lines) {
		text = append(text, "")
	}
	d.splice(at, at, text)
}

// unflow rewrites a flow mapping value ({a: 1, b: 2}) as a block.
func (d *Doc) unflow(e entry) error {
	lines := []string{e.key.Value + ":"}
	for i := 0; i+1 < len(e.val.Content); i += 2 {
		v := *e.val.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			v.Style |= yaml.FlowStyle
		}
		b, err := yaml.Marshal(&v)
		if err != nil {
			return err
		}
		lines = append(lines, "  "+e.val.Content[i].Value+": "+strings.TrimRight(string(b), "\n"))
	}
	d.splice(e.start, e.end, reindent(strings.Join(lines, "\n"), e.col))
	return d.check()
}

// commented returns the line in [from, to) that is "# key:" at col, or -1.
func (d *Doc) commented(from, to, col int, key string) int {
	for i := from; i < to && i < len(d.lines); i++ {
		l := d.lines[i]
		if indent(l) != col {
			continue
		}
		t := strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(t, "#"); ok && strings.HasPrefix(strings.TrimSpace(rest), key+":") {
			return i
		}
	}
	return -1
}

// uncomment replaces a commented-out option line with line, keeping the
// note that followed its example value ("# key: x   # note") at its column.
func uncomment(old string, col int, line string) string {
	head := strings.Repeat(" ", col) + line
	first := strings.Index(old, "#")
	i := strings.Index(old[first+1:], " #")
	if first < 0 || i < 0 {
		return head
	}
	at := first + 1 + i + 1
	return alignComment(head, old[at:], utf8.RuneCountInString(old[:at]))
}

// replaceValue rewrites "key: old   # note" as "key: raw   # note",
// keeping the note at its column when it fits.
func replaceValue(line string, col int, key, raw, comment string) string {
	at := -1
	if comment != "" {
		at = strings.LastIndex(line, comment)
	}
	head := strings.Repeat(" ", col) + key + ": " + raw
	if at < 0 {
		return head
	}
	return alignComment(head, comment, at)
}

func alignComment(head, comment string, at int) string {
	if comment == "" {
		return head
	}
	if n := at - utf8.RuneCountInString(head); n >= 1 {
		return head + strings.Repeat(" ", n) + comment
	}
	return head + "   " + comment
}

// reindent shifts every line of block right by col spaces.
func reindent(block string, col int) []string {
	lines := strings.Split(block, "\n")
	pad := strings.Repeat(" ", col)
	for i, l := range lines {
		if l != "" {
			lines[i] = pad + l
		}
	}
	return lines
}

func isNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// Scalar writes s as a YAML scalar, quoted when needed.
func Scalar(s string) string { return scalar(s) }

// FlowList writes ss as a YAML flow list.
func FlowList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = scalar(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}
