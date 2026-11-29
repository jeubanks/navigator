package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

func TestEncodeDropsDataToFit(t *testing.T) {
	big := json.RawMessage(`"` + strings.Repeat("x", 5000) + `"`)
	resp := protocol.Response{Proto: protocol.Version, Results: []protocol.Result{{ID: "a", OK: true, Data: big}, {ID: "b", OK: true, Data: big}}}
	out := encode(resp, 7000)
	var got protocol.Response
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Truncated || got.Results[0].Data == nil || got.Results[1].Data != nil || got.Results[1].OK {
		t.Errorf("got %+v", got)
	}
}

func TestRunRejectsBadRequests(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--run", "-"}, strings.NewReader(`{"proto":"nav.collector/v2"}`), &out, &errb); code != 65 || !strings.Contains(errb.String(), "speaks") {
		t.Errorf("v2: code %d, %s", code, errb.String())
	}
	if code := run([]string{"--bogus"}, nil, &out, &errb); code != 64 {
		t.Errorf("usage: code %d", code)
	}
	out.Reset()
	if code := run([]string{"--version"}, nil, &out, &errb); code != 0 || !strings.Contains(out.String(), protocol.Version) {
		t.Errorf("version: %d %s", code, out.String())
	}
}

func TestRunAnswers(t *testing.T) {
	var out, errb bytes.Buffer
	req := `{"proto":"nav.collector/v1.3","tasks":[{"id":"c","kind":"cgroup","pids":[999999]}]}`
	if code := run([]string{"--run", "-"}, strings.NewReader(req), &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	var resp protocol.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.Results) != 1 || !resp.Results[0].OK {
		t.Errorf("resp %s, %v", out.String(), err)
	}
}
