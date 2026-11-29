package netfs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
)

// recording is every command's result on a real host.
type recording struct {
	Host       string              `json:"host"`
	RecordedAt time.Time           `json:"recorded_at"`
	Commands   map[string]recorded `json:"commands"`
}

type recorded struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit,omitempty"`
}

func loadRecording(t *testing.T, name string) *recording {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var r recording
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// replay answers from a recording and keeps every command it was asked.
type replay struct {
	rec   *recording
	mu    sync.Mutex
	calls []string
}

func (r *replay) Run(ctx context.Context, cmd string) (transport.Result, error) {
	if err := ctx.Err(); err != nil {
		return transport.Result{}, err
	}
	r.mu.Lock()
	r.calls = append(r.calls, cmd)
	r.mu.Unlock()
	c, ok := r.rec.Commands[cmd]
	if !ok {
		return transport.Result{}, fmt.Errorf("replay: no recording for %q", cmd)
	}
	return transport.Result{Stdout: c.Stdout, Stderr: c.Stderr, ExitCode: c.Exit}, nil
}

func (r *replay) Close() error { return nil }

func newEnv(tr transport.Transport, vars map[string]any) *module.Env {
	tg := inventory.Target{Name: "navdev", Kind: inventory.KindHost, Platform: "linux", Transport: "ssh", Vars: vars}
	return module.NewEnv(tg, func(context.Context, inventory.Target) (transport.Transport, error) { return tr, nil }, nil)
}

type recorder struct {
	tr  transport.Transport
	mu  sync.Mutex
	rec *recording
}

func (r *recorder) Run(ctx context.Context, cmd string) (transport.Result, error) {
	res, err := r.tr.Run(ctx, cmd)
	if err == nil {
		r.mu.Lock()
		r.rec.Commands[cmd] = recorded{Stdout: res.Stdout, Stderr: res.Stderr, Exit: res.ExitCode}
		r.mu.Unlock()
	}
	return res, err
}

func (r *recorder) Close() error { return nil }

// MAC addresses and global or unique-local IPv6 addresses are scrubbed:
// the repository is public.
var (
	macRE  = regexp.MustCompile(`(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	ipv6RE = regexp.MustCompile(`\b(fd[0-9a-f]{2}|2[0-9a-f]{3}):[0-9a-f]{1,4}:[0-9a-f]{1,4}:[0-9a-f]{1,4}(:[0-9a-f:]*[0-9a-f])?\b`)
)

// TestRecordFixtures records a host into testdata/<name>.json. Skipped unless
// NAV_RECORD_TARGET (user@host) and NAV_RECORD_NAME are set:
//
//	NAV_RECORD_TARGET=john@10.0.10.87 NAV_RECORD_NAME=navdev NAV_RECORD_SUDO=1 go test -run TestRecordFixtures ./modules/netfs
func TestRecordFixtures(t *testing.T) {
	target, name := os.Getenv("NAV_RECORD_TARGET"), os.Getenv("NAV_RECORD_NAME")
	if target == "" || name == "" {
		t.Skip("set NAV_RECORD_TARGET and NAV_RECORD_NAME to record fixtures")
	}
	user, addr, _ := strings.Cut(target, "@")
	pool := transport.NewSSH(transport.SSHOptions{})
	defer func() { _ = pool.Close() }()
	tg := inventory.Target{Name: addr, Kind: inventory.KindHost, Platform: "linux", Transport: "ssh", Address: addr, User: user,
		Vars: map[string]any{"sudo": os.Getenv("NAV_RECORD_SUDO") != ""}}
	tr, err := pool.Dial(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{tr: tr, rec: &recording{Host: name, RecordedAt: time.Now().UTC().Truncate(time.Second), Commands: map[string]recorded{}}}
	env := module.NewEnv(tg, func(context.Context, inventory.Target) (transport.Transport, error) { return rec, nil }, nil)
	m := New()
	if _, err := m.Collect(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Check(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(rec.rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = macRE.ReplaceAll(b, []byte("02:00:00:00:00:00"))
	b = ipv6RE.ReplaceAll(b, []byte("2001:db8::87"))
	if err := os.WriteFile("testdata/"+name+".json", append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
