// Package agent runs collector tasks. It is the body of nav-collector and
// uses only the standard library. It reads /proc, /sys and netlink; it
// opens no TCP or UDP sockets, runs no other program, and writes nothing.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// FS is the root that /proc and /sys are read under; tests point it at a
// fixture tree.
type FS string

func (f FS) path(p string) string { return string(f) + p }

// Run performs the request's tasks until ctx ends and returns the response.
// Tasks of unknown kinds fail one by one; they do not fail the run. pre is
// what Prepare opened before the sandbox; nil opens everything now.
func Run(ctx context.Context, fs FS, req protocol.Request, build protocol.Build, pre *Prepared) protocol.Response {
	resp := protocol.Response{
		Proto:        protocol.Version,
		Collector:    build,
		Capabilities: protocol.Kinds,
		EUID:         os.Geteuid(),
		Results:      make([]protocol.Result, len(req.Tasks)),
	}
	workers := req.Limits.Workers
	if workers <= 0 {
		workers = 4
	}
	for i, t := range req.Tasks {
		start := time.Now()
		var data any
		var err error
		switch t.Kind {
		case protocol.KindNetns:
			data = readNetns(ctx, fs, t.PIDs, workers, pre)
		case protocol.KindCgroup:
			data = readCgroups(fs, t.PIDs)
		case protocol.KindMounts:
			var scan *mntScan
			if pre != nil {
				scan = pre.mnt
			}
			data = readMounts(ctx, fs, t.SampleS, scan)
		case protocol.KindStatfs:
			data = readStatfs(t.Paths, t.TimeoutMS)
		case protocol.KindReadProbe:
			data = readProbe(t.Paths, t.MB, t.TimeoutMS)
		default:
			err = fmt.Errorf("unknown task kind %q", t.Kind)
		}
		r := protocol.Result{ID: t.ID, OK: err == nil, DurationMS: time.Since(start).Milliseconds()}
		if err != nil {
			r.Error = err.Error()
		} else if r.Data, err = json.Marshal(data); err != nil {
			r.OK, r.Error = false, err.Error()
		}
		resp.Results[i] = r
		if ctx.Err() != nil {
			resp.Results = resp.Results[:i+1]
			resp.Truncated = true
			break
		}
	}
	return resp
}

func readNetns(ctx context.Context, fs FS, pids []int, workers int, pre *Prepared) protocol.NetnsResult {
	out := protocol.NetnsResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, pid := range append([]int{0}, pids...) {
		if pid < 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			ns := netnsOf(fs, pid, pre.handle(pid))
			mu.Lock()
			out[strconv.Itoa(pid)] = ns
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// netnsOf reads one namespace. Entering it needs a dedicated OS thread,
// which is thrown away afterwards so no other goroutine runs in it.
func netnsOf(fs FS, pid int, h *nsHandle) protocol.Netns {
	ch := make(chan protocol.Netns, 1)
	go func() {
		runtime.LockOSThread()
		// No UnlockOSThread: the thread may have changed namespace, so it
		// exits with this goroutine.
		ch <- enterAndRead(fs, pid, h)
	}()
	return <-ch
}
