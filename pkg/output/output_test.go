package output

import (
	"bytes"
	"strings"
	"testing"
)

type row struct {
	Name string `json:"name" yaml:"name"`
	Kind string `json:"kind" yaml:"kind"`
}

func sample() TableData {
	data := []row{{"web-1", "host"}, {"leaf-1", "switch"}}
	return TableData{
		Head: []string{"name", "kind"},
		Body: [][]string{{"web-1", "host"}, {"leaf-1", "switch"}},
		Data: data,
	}
}

func TestRender(t *testing.T) {
	cases := map[Format][]string{
		Table: {"NAME    KIND", "leaf-1  switch"},
		JSON:  {`"name": "web-1"`, `"kind": "switch"`},
		YAML:  {"- name: web-1", "  kind: switch"},
	}
	for f, wants := range cases {
		t.Run(string(f), func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, f, sample()); err != nil {
				t.Fatal(err)
			}
			for _, want := range wants {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("output missing %q:\n%s", want, buf.String())
				}
			}
		})
	}
}

func TestRenderNonTabular(t *testing.T) {
	if err := Render(&bytes.Buffer{}, Table, map[string]int{"a": 1}); err == nil {
		t.Error("expected error rendering a map as a table")
	}
	if err := Render(&bytes.Buffer{}, JSON, map[string]int{"a": 1}); err != nil {
		t.Error(err)
	}
}

func TestParseFormat(t *testing.T) {
	if f, err := ParseFormat("JSON"); err != nil || f != JSON {
		t.Errorf("got %v %v", f, err)
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("expected error")
	}
}
