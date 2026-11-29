// Command nav-collector is the short-lived helper nav pushes to a Linux
// target over SSH, runs once and removes. It reads a request (a file, or
// "-" for stdin), deletes its own file and the request, does the read-only
// tasks asked for within the request's limits, and writes one JSON
// response to stdout. See docs/remote-collector.md.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jeubanks/navigator/internal/version"
	"github.com/jeubanks/navigator/pkg/collector/agent"
	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	build := protocol.Build{Version: version.Version, Commit: version.Commit, GOARCH: runtime.GOARCH}
	if len(args) == 1 && args[0] == "--version" {
		_, _ = fmt.Fprintf(stdout, "nav-collector %s (%s, %s) %s\n", build.Version, build.Commit, build.GOARCH, protocol.Version)
		return 0
	}
	if len(args) != 2 || args[0] != "--run" {
		_, _ = fmt.Fprintln(stderr, "usage: nav-collector --run <request.json|->  (started by nav; see docs/remote-collector.md)")
		return 64
	}
	req, err := readRequest(args[1], stdin)
	// Leave nothing on disk, whatever happens next: Linux keeps a running
	// file's inode, so the binary can unlink itself.
	selfDelete()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "nav-collector:", err)
		return 65
	}
	agent.Harden()
	// Namespace and root handles first: once Landlock is on, even root
	// may not open another process's /proc/<pid>/ns/* or root.
	pre := agent.Prepare("", req)
	defer pre.Close()
	// From here on the kernel forbids the collector any file write and,
	// on Linux 6.7 and later, any TCP socket.
	sb, lockErr := agent.Lockdown()
	if lockErr != nil {
		sb.LandlockErr = lockErr.Error()
	}
	// Then what Landlock cannot stop: other sockets, exec, mount, ptrace,
	// signals, and capabilities beyond what the tasks need.
	capErr, secErr := agent.Restrict()
	sb.Caps, sb.Seccomp = capErr == nil, secErr == nil
	if capErr != nil {
		sb.CapsErr = capErr.Error()
	}
	if secErr != nil {
		sb.SeccompErr = secErr.Error()
	}
	sandbox := sb.String()
	if err := agent.CheckSandbox(req.Sandbox, sb, lockErr); err != nil {
		_, _ = fmt.Fprintln(stderr, "nav-collector:", err)
		return protocol.ExitSandbox
	}
	limits := req.Limits
	if limits.Procs > 0 {
		runtime.GOMAXPROCS(limits.Procs)
	}
	if limits.MaxRSSMB <= 0 {
		limits.MaxRSSMB = 256
	}
	if limits.MaxOutputMB <= 0 {
		limits.MaxOutputMB = 32
	}
	debug.SetMemoryLimit(int64(limits.MaxRSSMB) << 20 / 4)
	go agent.Watchdog(int64(limits.MaxRSSMB)<<20, stderr)

	deadline := time.Now().Add(timeoutFor(req, time.Now()))
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	resp := agent.Run(ctx, "", req, build, pre)
	resp.Sandbox = sandbox
	out := encode(resp, limits.MaxOutputMB<<20)
	if _, err := stdout.Write(out); err != nil {
		return 1
	}
	if resp.Truncated {
		return protocol.ExitTruncated
	}
	return protocol.ExitOK
}

// timeoutFor is how long to run. TimeoutMS counts from now on this
// host's clock, so a skewed clock does not matter; an old nav's absolute
// Deadline is the fallback. Either is capped at protocol.MaxTimeout, and
// nothing usable means 60 seconds.
func timeoutFor(req protocol.Request, now time.Time) time.Duration {
	d := 60 * time.Second
	switch {
	case req.TimeoutMS > 0:
		d = time.Duration(req.TimeoutMS) * time.Millisecond
	case !req.Deadline.IsZero() && req.Deadline.After(now):
		d = req.Deadline.Sub(now)
	}
	return min(d, protocol.MaxTimeout)
}

func readRequest(path string, stdin io.Reader) (protocol.Request, error) {
	var req protocol.Request
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(stdin, 1<<20))
	} else {
		b, err = os.ReadFile(path)
		_ = os.Remove(path)
	}
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(b, &req); err != nil {
		return req, fmt.Errorf("request: %w", err)
	}
	if !protocol.Compatible(req.Proto) {
		return req, fmt.Errorf("request speaks %q, this collector %q", req.Proto, protocol.Version)
	}
	return req, nil
}

// selfDelete removes the executable and its private directory, but only
// when it runs from one of nav's own nav-collector.* directories, so a
// copy someone runs by hand is left alone.
func selfDelete() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Dir(exe)
	if !strings.HasPrefix(filepath.Base(dir), "nav-collector.") {
		return
	}
	_ = os.Remove(exe)
	_ = os.Remove(dir) // only when already empty; the script removes the rest
}

// encode marshals resp, dropping task data from the end until it fits.
func encode(resp protocol.Response, limit int) []byte {
	for {
		b, err := json.Marshal(resp)
		if err != nil {
			return []byte(`{"proto":"` + protocol.Version + `","results":[],"truncated":true}`)
		}
		if len(b) <= limit {
			return append(b, '\n')
		}
		resp.Truncated = true
		dropped := false
		for i := len(resp.Results) - 1; i >= 0; i-- {
			if resp.Results[i].Data != nil {
				resp.Results[i].Data, resp.Results[i].OK = nil, false
				resp.Results[i].Error = "dropped: response over the output limit"
				dropped = true
				break
			}
		}
		if !dropped {
			resp.Results = nil
		}
	}
}
