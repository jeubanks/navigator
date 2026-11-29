package netfs

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jeubanks/navigator/internal/version"
	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/collector/protocol"
	"github.com/jeubanks/navigator/pkg/module"
	"github.com/jeubanks/navigator/pkg/netfs"
)

// collectorRun records whether and how the collector ran, for facts.
type collectorRun struct {
	Ran        bool   `json:"ran"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
	AsRoot     bool   `json:"as_root,omitempty"`
	Namespaces int    `json:"namespaces,omitempty"` // with network mounts
	Millis     int64  `json:"duration_ms,omitempty"`
	Sandbox    string `json:"sandbox,omitempty"`
}

var containerCgroup = regexp.MustCompile(`(?:docker-|libpod-|cri-containerd-|crio-)([0-9a-f]{12})[0-9a-f]*\.scope|/docker/([0-9a-f]{12})`)

// nsName names a mount namespace for messages: its container when the
// cgroup says, else its first process.
func nsName(ns protocol.MountNS) string {
	if m := containerCgroup.FindStringSubmatch(ns.Cgroup); m != nil {
		return "container " + m[1] + m[2]
	}
	pid := 0
	if len(ns.PIDs) > 0 {
		pid = ns.PIDs[0]
	}
	if ns.Comm != "" {
		return fmt.Sprintf("pid %d (%s)", pid, ns.Comm)
	}
	return "pid " + strconv.Itoa(pid)
}

// runCollector pushes nav-collector when the target allows it, to find
// network mounts in other mount namespaces and, when asked, stat mounts
// on threads it can abandon.
func (h *host) runCollector(ctx context.Context, env *module.Env, x exec, checks bool) {
	vars := env.Target.Vars
	if h.uid < 0 {
		h.collector = collectorRun{Reason: "the login user's UID is unknown"}
		return
	}
	p := collector.PlanFor(vars, h.uid, x.sudo, version.Version)
	if !p.Push {
		h.collector = collectorRun{Reason: p.Why}
		return
	}
	tasks := []protocol.Task{{ID: "mounts", Kind: protocol.KindMounts, SampleS: h.sampleSecs}}
	if checks {
		if paths := h.readPaths(stringsVar(vars, "netfs_read_probe")); len(paths) > 0 {
			tasks = append(tasks, protocol.Task{ID: "readprobe", Kind: protocol.KindReadProbe, Paths: paths,
				MB: intVar(vars, "netfs_read_probe_mb", 64), TimeoutMS: 1000 * intVar(vars, "netfs_read_probe_timeout_s", 30)})
		}
		if paths := h.statPaths(stringsVar(vars, "netfs_probe_mounts")); len(paths) > 0 {
			tasks = append(tasks, protocol.Task{ID: "statfs", Kind: protocol.KindStatfs, Paths: paths,
				TimeoutMS: 1000 * intVar(vars, "nfs_probe_timeout_s", defaultProbeTimeoS)})
		}
	}
	res, err := collector.Run(ctx, x.tr, p.Opts, tasks)
	if err != nil {
		h.collector = collectorRun{Error: err.Error(), AsRoot: p.AsRoot}
		h.unavailable["collector"] = err.Error()
		return
	}
	h.collector = collectorRun{Ran: true, AsRoot: p.AsRoot, Millis: res.Duration.Milliseconds(), Sandbox: res.Response.Sandbox}
	for _, r := range res.Response.Results {
		if !r.OK {
			h.unavailable["collector "+r.ID] = r.Error
			continue
		}
		switch r.ID {
		case "mounts":
			var mr protocol.MountsResult
			if json.Unmarshal(r.Data, &mr) == nil {
				h.addNamespaces(mr)
			}
		case "statfs":
			_ = json.Unmarshal(r.Data, &h.statfs)
		case "readprobe":
			_ = json.Unmarshal(r.Data, &h.reads)
		}
	}
	if !p.AsRoot && h.uid != 0 {
		h.unavailable["other namespaces"] = "the collector ran as the login user and sees only its own processes; collector_run_as: root (or sudo) reads them all"
	}
}

// statPaths are the netfs_probe_mounts that are mounted here and whose
// server has not stopped answering: never stat a mount known to be hung.
func (h *host) statPaths(want []string) []string {
	down := netfs.Unanswered(h.events)
	var out []string
	for _, m := range append(append([]netfs.Mount{}, h.mounts...), h.smb.mounts...) {
		if m.Namespace != "" || !slices.Contains(want, m.MountPoint) {
			continue
		}
		if _, hung := down[m.Server]; hung {
			continue
		}
		if _, hung := down[m.ServerAddr]; hung {
			continue
		}
		out = append(out, m.MountPoint)
	}
	return out
}

// addNamespaces merges what the collector found: a mount another namespace
// shares with the host (a bind or a volume) is noted on the host's mount;
// one only that namespace has is added, with its counters. Mounts
// netfs_ignore_mounts leaves out stay out: by mount point, and by device
// when they are the host's ignored mounts seen through a namespace.
func (h *host) addNamespaces(mr protocol.MountsResult) {
	byDev := map[string]*netfs.Mount{}
	for i := range h.mounts {
		byDev[h.mounts[i].Dev] = &h.mounts[i]
	}
	for i := range h.smb.mounts {
		byDev[h.smb.mounts[i].Dev] = &h.smb.mounts[i]
	}
	for _, ns := range mr.Namespaces {
		name := nsName(ns)
		stats := netfs.ParseMountstats(ns.Stats)
		var later map[string]*netfs.MountStats
		if ns.Stats2 != "" {
			later = netfs.ParseMountstats(ns.Stats2)
		}
		added := false
		for _, m := range netfs.ParseMountinfo(ns.Mountinfo) {
			if matchAny(h.ignore, m.MountPoint) || m.Dev != "" && h.ignoredDevs[m.Dev] {
				continue
			}
			if host, ok := byDev[m.Dev]; ok && m.Dev != "" {
				// Services with private mounts copy the host's whole tree;
				// only containers are worth naming.
				note := name + " at " + m.MountPoint
				if strings.HasPrefix(name, "container ") && !slices.Contains(host.UsedBy, note) {
					host.UsedBy = append(host.UsedBy, note)
				}
				continue
			}
			m.Namespace = name
			m.Stats = stats[m.MountPoint]
			if later != nil && m.Stats != nil {
				if l := later[m.MountPoint]; l != nil {
					if h.sample == nil {
						h.sample = map[string]*netfs.MountStats{}
					}
					h.sample[m.Key()] = l.Sub(m.Stats, float64(h.sampleSecs))
					m.Stats = l
				}
			}
			if netfs.IsNFS(m.Type) {
				h.mounts = append(h.mounts, m)
			} else {
				h.smb.mounts = append(h.smb.mounts, m)
			}
			added = true
		}
		if added {
			h.collector.Namespaces++
		}
	}
}

// readPaths are the netfs_read_probe files nav may read: absolute, clean,
// on a network mount of this host whose server has not stopped answering.
func (h *host) readPaths(want []string) []string {
	down := netfs.Unanswered(h.events)
	var out []string
	for _, p := range want {
		// Target paths are POSIX whatever this machine is: path, not filepath.
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
			h.readRefused = append(h.readRefused, p+": not a clean absolute path")
			continue
		}
		var on *netfs.Mount
		for _, m := range append(append([]netfs.Mount{}, h.mounts...), h.smb.mounts...) {
			if m.Namespace == "" && strings.HasPrefix(p, strings.TrimSuffix(m.MountPoint, "/")+"/") {
				if on == nil || len(m.MountPoint) > len(on.MountPoint) {
					mm := m
					on = &mm
				}
			}
		}
		switch {
		case on == nil:
			h.readRefused = append(h.readRefused, p+": not on an NFS or SMB mount of this host")
			continue
		case !down[on.Server].IsZero() || !down[on.ServerAddr].IsZero():
			h.readRefused = append(h.readRefused, p+": its server is not responding, so nav will not touch the mount")
			continue
		}
		out = append(out, p)
	}
	return out
}

func (h *host) checkReadProbe(minMiBps float64) module.CheckResult {
	v := newVerdict()
	for _, why := range h.readRefused {
		v.add(module.StatusWarn, "not read: %s", why)
	}
	var ok []string
	for _, p := range sortedKeys(h.reads) {
		r := h.reads[p]
		switch {
		case r.Hung:
			v.add(module.StatusFail, "reading %s did not finish within %d ms: the mount is stuck (nav's collector stays behind until the server answers)", p, r.MS)
		case !r.OK:
			v.add(module.StatusWarn, "reading %s failed: %s (nav never creates or writes the probe file; make one with dd if=/dev/urandom)", p, r.Error)
		case minMiBps > 0 && r.MiBps < minMiBps:
			v.add(module.StatusWarn, "%s read at %.0f MiB/s, under netfs_read_min_mibps %.0f", p, r.MiBps, minMiBps)
		default:
			note := ""
			if !r.Direct {
				note = ", cached (O_DIRECT refused)"
			}
			ok = append(ok, fmt.Sprintf("%s at %.0f MiB/s (%d MiB in %d ms%s)", p, r.MiBps, r.Bytes>>20, r.MS, note))
		}
	}
	r := v.result("netfs.read-probe", "read "+strings.Join(ok, ", "))
	if len(v.notes) > 0 && len(ok) > 0 {
		r.Message += "; read " + strings.Join(ok, ", ")
	}
	return r
}

func (h *host) checkStatProbe(warnMS float64) module.CheckResult {
	v := newVerdict()
	var ok []string
	for _, p := range sortedKeys(h.statfs) {
		r := h.statfs[p]
		switch {
		case r.Hung:
			v.add(module.StatusFail, "statfs on %s did not return within %d ms: the mount is hung (nav's collector stays behind in uninterruptible sleep until the server answers)", p, r.MS)
		case !r.OK:
			v.add(module.StatusFail, "statfs on %s failed: %s", p, r.Error)
		case float64(r.MS) > warnMS:
			v.add(module.StatusWarn, "statfs on %s took %d ms", p, r.MS)
		default:
			ok = append(ok, fmt.Sprintf("%s in %d ms", p, r.MS))
		}
	}
	return v.result("netfs.stat-probe", "statfs answered: "+strings.Join(ok, ", "))
}
