package agent

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

var networkFS = map[string]bool{"nfs": true, "nfs4": true, "cifs": true, "smb3": true}

// networkLines keeps mountinfo lines for network file systems and returns
// their mount points.
func networkLines(mi string) (lines []string, points map[string]bool) {
	points = map[string]bool{}
	for _, l := range strings.Split(mi, "\n") {
		pre, post, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		pf, qf := strings.Fields(pre), strings.Fields(post)
		if len(pf) < 5 || len(qf) < 1 || !networkFS[qf[0]] {
			continue
		}
		lines = append(lines, l)
		points[pf[4]] = true
	}
	return lines, points
}

// statsBlocks keeps the mountstats blocks of the given mount points.
func statsBlocks(ms string, points map[string]bool) string {
	var b strings.Builder
	keep := false
	for _, l := range strings.Split(ms, "\n") {
		if strings.HasPrefix(l, "device ") {
			f := strings.Fields(l)
			keep = len(f) >= 5 && f[2] == "mounted" && f[3] == "on" && points[f[4]]
		}
		if keep {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// readMounts finds the other mount namespaces with network mounts.
func readMounts(ctx context.Context, fs FS, sample int) protocol.MountsResult {
	var res protocol.MountsResult
	res.HostInode, _ = nsInode(fs.path("/proc/self/ns/mnt"))
	entries, err := os.ReadDir(fs.path("/proc"))
	if err != nil {
		return res
	}
	byNS := map[uint64][]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		res.Scanned++
		ino, err := nsInode(fs.path("/proc/" + e.Name() + "/ns/mnt"))
		if err != nil || ino == res.HostInode {
			continue
		}
		byNS[ino] = append(byNS[ino], pid)
	}
	inodes := make([]uint64, 0, len(byNS))
	for ino := range byNS {
		inodes = append(inodes, ino)
	}
	sort.Slice(inodes, func(i, j int) bool { return inodes[i] < inodes[j] })
	type pending struct {
		ns     protocol.MountNS
		pid    string
		points map[string]bool
	}
	var found []pending
	for _, ino := range inodes {
		pids := byNS[ino]
		sort.Ints(pids)
		pid := strconv.Itoa(pids[0])
		b, err := os.ReadFile(fs.path("/proc/" + pid + "/mountinfo"))
		if err != nil {
			continue
		}
		lines, points := networkLines(string(b))
		if len(lines) == 0 {
			continue
		}
		ns := protocol.MountNS{Inode: ino, PIDs: pids[:min(5, len(pids))], Mountinfo: strings.Join(lines, "\n") + "\n"}
		if c, err := os.ReadFile(fs.path("/proc/" + pid + "/comm")); err == nil {
			ns.Comm = strings.TrimSpace(string(c))
		}
		if c, err := os.ReadFile(fs.path("/proc/" + pid + "/cgroup")); err == nil {
			for _, l := range strings.Split(string(c), "\n") {
				if p, ok := strings.CutPrefix(l, "0::"); ok {
					ns.Cgroup = p
				}
			}
		}
		if ms, err := os.ReadFile(fs.path("/proc/" + pid + "/mountstats")); err == nil {
			ns.Stats = statsBlocks(string(ms), points)
		}
		found = append(found, pending{ns, pid, points})
	}
	if sample > 0 && len(found) > 0 {
		select {
		case <-time.After(time.Duration(sample) * time.Second):
			for i := range found {
				if ms, err := os.ReadFile(fs.path("/proc/" + found[i].pid + "/mountstats")); err == nil {
					found[i].ns.Stats2 = statsBlocks(string(ms), found[i].points)
				}
			}
		case <-ctx.Done():
		}
	}
	for _, f := range found {
		res.Namespaces = append(res.Namespaces, f.ns)
	}
	return res
}

// readStatfs probes each path on its own goroutine and gives up on it after
// the timeout. A goroutine stuck in a hung mount stays blocked; the
// collector still answers and exits, though the kernel keeps the process
// until the call returns.
func readStatfs(paths []string, timeoutMS int) protocol.StatfsResult {
	if timeoutMS <= 0 {
		timeoutMS = 2000
	}
	out := protocol.StatfsResult{}
	type answer struct {
		path string
		r    protocol.Statfs
	}
	ch := make(chan answer, len(paths))
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			out[p] = protocol.Statfs{Error: "not an absolute path"}
			continue
		}
		go func() {
			start := time.Now()
			err := statfs(p)
			r := protocol.Statfs{OK: err == nil, MS: time.Since(start).Milliseconds()}
			if err != nil {
				r.Error = err.Error()
			}
			ch <- answer{p, r}
		}()
	}
	deadline := time.After(time.Duration(timeoutMS) * time.Millisecond)
	for range len(paths) - len(out) {
		select {
		case a := <-ch:
			out[a.path] = a.r
		case <-deadline:
			for _, p := range paths {
				if _, ok := out[p]; !ok {
					out[p] = protocol.Statfs{Hung: true, MS: int64(timeoutMS), Error: "no answer within the timeout"}
				}
			}
			return out
		}
	}
	return out
}
