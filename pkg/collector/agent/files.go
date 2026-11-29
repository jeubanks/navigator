package agent

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

func parseResolv(s *bufio.Scanner) *protocol.DNS {
	d := &protocol.DNS{}
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "nameserver":
			d.Nameservers = append(d.Nameservers, f[1])
		case "search", "domain":
			d.Search = append(d.Search, f[1:]...)
		}
	}
	return d
}

// readCgroups reads cgroup v2 accounting for each PID.
func readCgroups(fs FS, pids []int) protocol.CgroupResult {
	out := protocol.CgroupResult{}
	for _, pid := range pids {
		out[strconv.Itoa(pid)] = cgroupOf(fs, pid)
	}
	return out
}

func cgroupOf(fs FS, pid int) protocol.Cgroup {
	var cg protocol.Cgroup
	b, err := os.ReadFile(fs.path("/proc/" + strconv.Itoa(pid) + "/cgroup"))
	if err != nil {
		cg.Error = err.Error()
		return cg
	}
	for _, line := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			cg.Path = p
		}
	}
	if cg.Path == "" {
		cg.Error = "no cgroup v2 path (cgroup v1 host?)"
		return cg
	}
	dir := fs.path("/sys/fs/cgroup" + cg.Path)
	if _, err := os.Stat(dir); err != nil {
		cg.Error = err.Error()
		return cg
	}
	cg.MemoryCurrent = readInt(dir + "/memory.current")
	cg.MemoryPeak = readInt(dir + "/memory.peak")
	cg.PidsCurrent = readInt(dir + "/pids.current")
	if m, err := os.ReadFile(dir + "/memory.max"); err == nil && strings.TrimSpace(string(m)) != "max" {
		cg.MemoryMax, _ = strconv.ParseInt(strings.TrimSpace(string(m)), 10, 64)
	}
	if ev, err := os.ReadFile(dir + "/memory.events"); err == nil {
		for _, line := range strings.Split(string(ev), "\n") {
			k, v, _ := strings.Cut(line, " ")
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			switch k {
			case "oom":
				cg.OOM = n
			case "oom_kill":
				cg.OOMKill = n
			}
		}
	}
	if pr, err := os.ReadFile(dir + "/memory.pressure"); err == nil {
		for _, line := range strings.Split(string(pr), "\n") {
			if !strings.HasPrefix(line, "some ") {
				continue
			}
			for _, f := range strings.Fields(line) {
				if v, ok := strings.CutPrefix(f, "avg10="); ok {
					cg.PressureSome10, _ = strconv.ParseFloat(v, 64)
				}
			}
		}
	}
	return cg
}

func readInt(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}
