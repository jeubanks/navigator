// Package output renders results as a table, JSON or YAML.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

// Format is an output format.
type Format string

// Supported formats.
const (
	Table Format = "table"
	JSON  Format = "json"
	YAML  Format = "yaml"
)

// Formats lists every supported format.
var Formats = []Format{Table, JSON, YAML}

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	for _, f := range Formats {
		if string(f) == strings.ToLower(s) {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown output format %q (want table, json or yaml)", s)
}

// Tabular is implemented by values that can render as a table.
type Tabular interface {
	Headers() []string
	Rows() [][]string
}

// TableData is a ready-made Tabular. Data is what JSON and YAML render.
type TableData struct {
	Head []string
	Body [][]string
	Data any
}

// Headers implements Tabular.
func (t TableData) Headers() []string { return t.Head }

// Rows implements Tabular.
func (t TableData) Rows() [][]string { return t.Body }

// Render writes v to w in format f. For JSON and YAML, a TableData renders
// its Data field; for tables, v must implement Tabular.
func Render(w io.Writer, f Format, v any) error {
	data := v
	if td, ok := v.(TableData); ok {
		data = td.Data
	}
	switch f {
	case JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(data)
	case YAML:
		enc := yaml.NewEncoder(w)
		enc.SetIndent(2)
		if err := enc.Encode(data); err != nil {
			return err
		}
		return enc.Close()
	case Table, "":
		t, ok := v.(Tabular)
		if !ok {
			return fmt.Errorf("%T cannot be rendered as a table; use -o json or -o yaml", v)
		}
		return renderTable(w, t)
	default:
		return fmt.Errorf("unknown output format %q", f)
	}
}

func renderTable(w io.Writer, t Tabular) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, strings.Join(upper(t.Headers()), "\t")); err != nil {
		return err
	}
	for _, row := range t.Rows() {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func upper(xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = strings.ToUpper(x)
	}
	return out
}
