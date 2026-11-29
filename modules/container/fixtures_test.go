package container

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeubanks/navigator/pkg/inventory"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/transport"
)

// recording is a fixture: every command's result, and every API response
// by socket and path, as nav saw them on a real host.
type recording struct {
	Host       string                                `json:"host"`
	RecordedAt time.Time                             `json:"recorded_at"`
	Commands   map[string]recorded                   `json:"commands"`
	API        map[string]map[string]json.RawMessage `json:"api"`
}

type recorded struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit,omitempty"`
}

// loadRecording reads testdata/navdev.json, recorded from the lab host.
func loadRecording(t *testing.T) *recording {
	t.Helper()
	b, err := os.ReadFile("testdata/navdev.json")
	if err != nil {
		t.Fatal(err)
	}
	var r recording
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// replay is a transport that answers from a recording. Like the fixture
// transport it does not implement transport.Privileged, so modules fall
// back to "sudo -n", which is how sudo commands are recorded.
type replay struct {
	rec   *recording
	mu    sync.Mutex
	calls []string
	paths []string
	// noSockets makes DialUnix fail as an sshd without forwarding would.
	noSockets bool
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

func (r *replay) DialUnix(_ context.Context, sock string) (net.Conn, error) {
	bodies, ok := r.rec.API[sock]
	if !ok || r.noSockets {
		return nil, errors.New("ssh: rejected: connect failed (open failed)")
	}
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		r.mu.Lock()
		r.paths = append(r.paths, sock+" "+req.Method+" "+req.URL.RequestURI())
		r.mu.Unlock()
		res := &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}}}
		body, ok := bodies[req.URL.RequestURI()]
		if !ok {
			res.StatusCode, body = 404, json.RawMessage(`{"message":"no such path in recording"}`)
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
		res.ContentLength = int64(len(body))
		_ = res.Write(server)
	}()
	return client, nil
}

func newEnv(tr transport.Transport, vars map[string]any) *module.Env {
	tg := inventory.Target{Name: "navdev", Kind: inventory.KindHost, Platform: "linux", Transport: "ssh", Vars: vars}
	return module.NewEnv(tg, func(context.Context, inventory.Target) (transport.Transport, error) { return tr, nil }, nil)
}

// --- recording ---

// recorder wraps a real transport and keeps what it saw.
type recorder struct {
	tr  transport.Transport
	mu  sync.Mutex
	rec *recording
}

func (r *recorder) keep(cmd string, res transport.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rec.Commands[cmd] = recorded{Stdout: res.Stdout, Stderr: res.Stderr, Exit: res.ExitCode}
}

func (r *recorder) Run(ctx context.Context, cmd string) (transport.Result, error) {
	res, err := r.tr.Run(ctx, cmd)
	if err == nil {
		r.keep(cmd, res)
	}
	return res, err
}

func (r *recorder) RunPrivileged(ctx context.Context, cmd string) (transport.Result, error) {
	res, err := r.tr.(transport.Privileged).RunPrivileged(ctx, cmd)
	if err == nil {
		r.keep("sudo -n "+cmd, res)
	}
	return res, err
}

func (r *recorder) Close() error { return nil }

func (r *recorder) DialUnix(ctx context.Context, sock string) (net.Conn, error) {
	c, err := r.tr.(transport.UnixDialer).DialUnix(ctx, sock)
	if err != nil {
		return nil, err
	}
	return &teeConn{Conn: c, done: func(w, rd []byte) { r.keepHTTP(sock, w, rd) }}, nil
}

func (r *recorder) keepHTTP(sock string, written, read []byte) {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(written)))
	if err != nil {
		return
	}
	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(read)), req)
	if err != nil {
		return
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != 200 {
		return
	}
	body, err := io.ReadAll(res.Body)
	if err != nil || !json.Valid(body) {
		return
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, body, "", "  ")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rec.API[sock] == nil {
		r.rec.API[sock] = map[string]json.RawMessage{}
	}
	r.rec.API[sock][req.URL.RequestURI()] = pretty.Bytes()
}

type teeConn struct {
	net.Conn
	mu          sync.Mutex
	written, rd bytes.Buffer
	once        sync.Once
	done        func(w, r []byte)
}

func (c *teeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *teeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.rd.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func (c *teeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.done(c.written.Bytes(), c.rd.Bytes())
	})
	return err
}

// MAC addresses are scrubbed: the repository is public.
var macRE = regexp.MustCompile(`(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b`)

// TestRecordFixtures records a real host's runtimes into testdata/<name>.json.
// It is skipped unless NAV_RECORD_TARGET (user@host) and NAV_RECORD_NAME
// are set; NAV_RECORD_BECOME (a become_credentials reference) also records
// the sudo paths. It reads through the sockets, then again through the
// CLIs, so both paths have fixtures:
//
//	NAV_RECORD_TARGET=john@10.0.10.87 NAV_RECORD_NAME=navdev NAV_RECORD_BECOME=keyring:navdev go test -run TestRecordFixtures ./modules/container
func TestRecordFixtures(t *testing.T) {
	target, name := os.Getenv("NAV_RECORD_TARGET"), os.Getenv("NAV_RECORD_NAME")
	if target == "" || name == "" {
		t.Skip("set NAV_RECORD_TARGET and NAV_RECORD_NAME to record fixtures")
	}
	user, addr, _ := strings.Cut(target, "@")
	pool := transport.NewSSH(transport.SSHOptions{})
	defer func() { _ = pool.Close() }()
	tg := inventory.Target{Name: addr, Kind: inventory.KindHost, Platform: "linux", Transport: "ssh", Address: addr, User: user,
		Credentials: os.Getenv("NAV_RECORD_CREDENTIALS"), BecomeCredentials: os.Getenv("NAV_RECORD_BECOME")}
	tr, err := pool.Dial(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{tr: tr, rec: &recording{Host: name, RecordedAt: time.Now().UTC().Truncate(time.Second),
		Commands: map[string]recorded{}, API: map[string]map[string]json.RawMessage{}}}
	m := New()
	for _, forward := range []bool{true, false} {
		tg.Vars = map[string]any{"container_socket_forward": forward}
		env := module.NewEnv(tg, func(context.Context, inventory.Target) (transport.Transport, error) { return rec, nil }, nil)
		if _, err := m.Check(context.Background(), env); err != nil {
			t.Fatal(err)
		}
	}
	b, err := json.MarshalIndent(rec.rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = macRE.ReplaceAll(b, []byte("02:00:00:00:00:00"))
	if err := os.WriteFile("testdata/"+name+".json", append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(rec.rec.Commands))
	for k := range rec.rec.Commands {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("recorded %d commands and %d sockets", len(keys), len(rec.rec.API))
}
