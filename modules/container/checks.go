package container

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jeubanks/navigator/pkg/collector"
	"github.com/jeubanks/navigator/pkg/container"
	"github.com/jeubanks/navigator/pkg/module"
)

// Commands the checks add to the probe. Exported so fixtures can be keyed
// on them.
const (
	CmdRoutes = "ip -j -4 route show table main"
	CmdLinks  = "ip -j link show"
)

// CmdDf returns the df command for a runtime's data root.
func CmdDf(root string) string { return "df -P -B1 " + shellQuote(root) }

// CmdLogSizes returns the stat command for container log files.
func CmdLogSizes(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return "stat -c '%s %n' " + strings.Join(q, " ")
}

// Defaults for the checks; vars override them.
const (
	defaultImageMaxAgeDays = 180
	defaultRestartWarn     = 5
	defaultLogMaxMB        = 1024
	defaultCPUOvercommit   = 2.0
	defaultFSWarnPct       = 85.0
	defaultFSFailPct       = 95.0
	defaultReclaimWarnPct  = 25.0
)

// now is replaced in tests.
var now = time.Now

// Check implements module.Checker.
func (*Module) Check(ctx context.Context, env *module.Env) ([]module.CheckResult, error) {
	h, x, err := gather(ctx, env)
	if err != nil {
		return nil, err
	}
	vars := env.Target.Vars
	out := []module.CheckResult{h.checkRuntime()}
	if len(h.snaps) == 0 {
		return out, nil
	}
	out = append(out,
		h.checkState(),
		h.checkRestarts(intVar(vars, "container_restart_warn", defaultRestartWarn)),
		h.checkOOM(),
		h.checkHealth(),
		h.checkExposure(stringsVar(vars, "container_expose_allow")),
		h.checkPrivileges(),
		h.checkImageAge(intVar(vars, "container_image_max_age_days", defaultImageMaxAgeDays)),
		h.checkCVEs(stringsVar(vars, "container_cve_reports"), strVar(vars, "container_cve_fail", "critical"), strVar(vars, "container_cve_warn", "high")),
		h.checkLimits(boolVar(vars, "container_require_memory_limit", false), floatVar(vars, "container_cpu_overcommit", defaultCPUOvercommit)),
		h.checkSubnets(ctx, x),
		h.checkMTU(ctx, x),
		h.checkDNS(),
		h.checkForwarding(ctx, x),
		h.checkDisk(ctx, x, floatVar(vars, "fs_warn_pct", defaultFSWarnPct), floatVar(vars, "fs_fail_pct", defaultFSFailPct)),
		h.checkLogs(ctx, x, intVar(vars, "container_log_max_mb", defaultLogMaxMB)),
	)
	if h.collector.Ran {
		out = append(out, sandboxCheck("container.collector-sandbox", h.collector.Sandbox))
	}
	h.attachJoin(out)
	return out, nil
}

// --- verdicts ---

type verdict struct {
	status module.Status
	notes  []string
}

func newVerdict() *verdict { return &verdict{status: module.StatusPass} }

func rank(s module.Status) int {
	return map[module.Status]int{module.StatusPass: 0, module.StatusSkip: 1, module.StatusWarn: 2, module.StatusFail: 3, module.StatusError: 4}[s]
}

func (v *verdict) add(s module.Status, format string, args ...any) {
	if rank(s) > rank(v.status) {
		v.status = s
	}
	v.notes = append(v.notes, fmt.Sprintf(format, args...))
}

func (v *verdict) result(id, ok string) module.CheckResult {
	r := module.CheckResult{ID: id, Status: v.status, Message: ok}
	if len(v.notes) > 0 {
		r.Message = strings.Join(v.notes, "; ")
		r.Details = map[string]any{"problems": v.notes}
	}
	return r
}

func skip(id, msg string) module.CheckResult {
	return module.CheckResult{ID: id, Status: module.StatusSkip, Message: msg}
}

// each calls f for every container, with its display name.
func (h *host) each(f func(s *container.Snapshot, c *container.Container, name string)) {
	for _, s := range h.snaps {
		for i := range s.Containers {
			c := &s.Containers[i]
			f(s, c, s.Runtime.ID+"/"+c.Name)
		}
	}
}

// rootful reports whether a runtime runs as root, so its port publishing
// and networks are the host's own.
func rootful(rt container.Runtime) bool { return !rt.Rootless }

// --- runtime ---

func (h *host) checkRuntime() module.CheckResult {
	v := newVerdict()
	for _, id := range sortedKeys(h.down) {
		v.add(module.StatusFail, "%s is installed but not running: %s", id, h.down[id])
	}
	for _, id := range sortedKeys(h.unavailable) {
		if strings.Contains(id, " ") || id == container.Podman && strings.HasPrefix(h.unavailable[id], "rootful containers not read") {
			continue // partial data, or rootful Podman nobody may use
		}
		v.add(module.StatusWarn, "%s not read: %s", id, h.unavailable[id])
	}
	if len(h.snaps) == 0 && len(v.notes) == 0 {
		return skip("container.runtime", "no container runtime found")
	}
	var ok []string
	for _, s := range h.snaps {
		ok = append(ok, fmt.Sprintf("%s %s (%s, %s)", s.Runtime.ID, s.Runtime.Version, s.Runtime.Via, plural(len(s.Containers), "container")))
	}
	r := v.result("container.runtime", strings.Join(ok, ", "))
	if len(v.notes) > 0 && len(ok) > 0 {
		r.Message += "; read: " + strings.Join(ok, ", ")
	}
	return r
}

// --- state, restarts, OOM, health ---

func (h *host) checkState() module.CheckResult {
	v := newVerdict()
	running, total := 0, 0
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		total++
		if c.Running() {
			running++
		}
		keepUp := c.RestartPolicy == "always" || c.RestartPolicy == "unless-stopped"
		stoppedBySignal := c.ExitCode == 0 || c.ExitCode == 137 || c.ExitCode == 143
		switch c.State {
		case "dead":
			v.add(module.StatusFail, "%s is dead", name)
		case "exited":
			switch {
			case (keepUp || c.RestartPolicy == "on-failure") && !stoppedBySignal:
				v.add(module.StatusFail, "%s exited with code %d and its %s restart policy gave up", name, c.ExitCode, c.RestartPolicy)
			case keepUp:
				v.add(module.StatusWarn, "%s has restart policy %s but is stopped (exit %d)", name, c.RestartPolicy, c.ExitCode)
			case c.ExitCode != 0 && !c.FinishedAt.IsZero() && now().Sub(c.FinishedAt) < 24*time.Hour:
				v.add(module.StatusWarn, "%s exited with code %d %s ago", name, c.ExitCode, ago(c.FinishedAt))
			}
		}
	})
	return v.result("container.state", fmt.Sprintf("%d of %d containers running, none failed", running, total))
}

func (h *host) checkRestarts(warn int) module.CheckResult {
	v := newVerdict()
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		switch {
		case c.State == "restarting":
			v.add(module.StatusFail, "%s is in a restart loop (%d restarts, last exit %d)", name, c.RestartCount, c.ExitCode)
		case warn > 0 && c.RestartCount >= warn:
			v.add(module.StatusWarn, "%s has restarted %d times", name, c.RestartCount)
		}
	})
	return v.result("container.restart-loop", "no container is restarting repeatedly")
}

func (h *host) checkOOM() module.CheckResult {
	v := newVerdict()
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		if c.OOMKilled {
			limit := "no memory limit, so the host ran out"
			if c.Limits.MemoryBytes > 0 {
				limit = "limit " + bytesHuman(c.Limits.MemoryBytes)
			}
			v.add(module.StatusFail, "%s was killed for running out of memory (%s)", name, limit)
		}
		cg := c.Cgroup
		if cg == nil || cg.Error != "" || !c.Running() {
			return
		}
		switch {
		case cg.OOMKill > 0:
			v.add(module.StatusWarn, "%s: the kernel killed %d of its processes for memory since it started (it kept running)", name, cg.OOMKill)
		case cg.MemoryMax > 0 && float64(cg.MemoryCurrent) >= 0.9*float64(cg.MemoryMax):
			v.add(module.StatusWarn, "%s uses %s of its %s memory limit", name, bytesHuman(cg.MemoryCurrent), bytesHuman(cg.MemoryMax))
		}
	})
	return v.result("container.oom", "no container was OOM-killed")
}

func (h *host) checkHealth() module.CheckResult {
	v := newVerdict()
	checked := 0
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		if c.Health == "" || !c.Running() {
			return
		}
		checked++
		switch {
		case c.Health == "unhealthy":
			v.add(module.StatusFail, "%s is unhealthy (%d failed checks in a row)", name, c.HealthFailing)
		case c.HealthFailing > 0:
			v.add(module.StatusWarn, "%s health check failing (%d in a row)", name, c.HealthFailing)
		}
	})
	if checked == 0 && len(v.notes) == 0 {
		return skip("container.health", "no running container has a health check")
	}
	return v.result("container.health", fmt.Sprintf("%d health-checked containers healthy", checked))
}

// --- exposure and privileges ---

func (h *host) checkExposure(allow []string) module.CheckResult {
	v := newVerdict()
	fw := ""
	for _, u := range []string{"firewalld.service", "ufw.service"} {
		if h.probe.units[u].active == "active" {
			fw = strings.TrimSuffix(u, ".service")
		}
	}
	seen := map[string]bool{}
	h.each(func(s *container.Snapshot, c *container.Container, name string) {
		if !c.Running() {
			return
		}
		for _, p := range c.Ports {
			key := strconv.Itoa(p.HostPort) + "/" + p.Proto
			if !p.AllAddresses() || slices.Contains(allow, key) || slices.Contains(allow, strconv.Itoa(p.HostPort)) || seen[name+key] {
				continue
			}
			seen[name+key] = true
			msg := fmt.Sprintf("%s publishes %s on all addresses (container port %d)", name, key, p.ContainerPort)
			if fw != "" && rootful(s.Runtime) {
				msg += "; " + s.Runtime.Name + "'s own firewall rules let it in whatever " + fw + " allows"
			}
			v.add(module.StatusWarn, "%s", msg)
		}
	})
	return v.result("container.exposure", "no unexpected ports published on all addresses")
}

func (h *host) checkPrivileges() module.CheckResult {
	v := newVerdict()
	risky := []string{"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		var why []string
		if c.Privileged {
			why = append(why, "privileged")
		}
		if c.NetworkMode == "host" {
			why = append(why, "host network")
		}
		for _, cp := range c.CapAdd {
			if slices.Contains(risky, strings.TrimPrefix(strings.ToUpper(cp), "CAP_")) {
				why = append(why, "capability "+cp)
			}
		}
		for _, m := range c.Mounts {
			base := path.Base(m.Source)
			switch {
			case m.Type == "bind" && (base == "docker.sock" || base == "podman.sock"):
				why = append(why, "runtime socket "+m.Source+" mounted (root on the host)")
			case m.Type == "bind" && m.Source == "/" && !m.ReadOnly:
				why = append(why, "host / mounted read-write")
			}
		}
		if len(why) > 0 {
			v.add(module.StatusWarn, "%s: %s", name, strings.Join(why, ", "))
		}
	})
	return v.result("container.privileges", "no privileged containers, host networking, risky capabilities or socket mounts")
}

// --- images ---

// normRef makes image references comparable: docker.io/library/nginx:latest,
// library/nginx and nginx are the same image.
func normRef(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	name, tag := ref, "latest"
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	name = strings.TrimPrefix(name, "docker.io/")
	name = strings.TrimPrefix(name, "library/")
	return name + ":" + tag
}

func (h *host) checkImageAge(maxDays int) module.CheckResult {
	v := newVerdict()
	for _, s := range h.snaps {
		byID := map[string]*container.Image{}
		byTag := map[string]*container.Image{}
		for i := range s.Images {
			im := &s.Images[i]
			byID[im.ID] = im
			for _, t := range im.Tags {
				byTag[normRef(t)] = im
			}
		}
		old := map[string]bool{}
		for i := range s.Containers {
			c := &s.Containers[i]
			name := s.Runtime.ID + "/" + c.Name
			if cur, ok := byTag[normRef(c.Image)]; ok && c.ImageID != "" && cur.ID != c.ImageID {
				v.add(module.StatusWarn, "%s runs an older %s than the one now pulled (%s, not %s); recreate it", name, c.Image, c.ImageID, cur.ID)
			}
			im := byID[c.ImageID]
			if im == nil || im.Created.IsZero() || maxDays <= 0 || old[im.ID] {
				continue
			}
			if age := now().Sub(im.Created); age > time.Duration(maxDays)*24*time.Hour {
				old[im.ID] = true
				v.add(module.StatusWarn, "%s image %s was built %d days ago (over %d)", name, c.Image, int(age.Hours()/24), maxDays)
			}
		}
	}
	return v.result("container.image-age", fmt.Sprintf("images in use are newer than %d days and current", maxDays))
}

// --- limits ---

func (h *host) checkLimits(requireMem bool, overcommit float64) module.CheckResult {
	v := newVerdict()
	for _, s := range h.snaps {
		var cpus float64
		var noMem []string
		for i := range s.Containers {
			c := &s.Containers[i]
			if !c.Running() {
				continue
			}
			name := s.Runtime.ID + "/" + c.Name
			cpus += c.Limits.CPUs
			if m := c.Limits.MemoryBytes; m > 0 && s.Runtime.MemTotal > 0 && m > s.Runtime.MemTotal {
				v.add(module.StatusFail, "%s memory limit %s is above the host's %s", name, bytesHuman(m), bytesHuman(s.Runtime.MemTotal))
			}
			if c.Limits.MemoryBytes == 0 {
				noMem = append(noMem, name)
			}
		}
		if s.Runtime.CPUs > 0 && overcommit > 0 && cpus > float64(s.Runtime.CPUs)*overcommit {
			v.add(module.StatusWarn, "%s running containers' CPU limits add up to %.1f, over %.0f× the host's %d CPUs", s.Runtime.ID, cpus, overcommit, s.Runtime.CPUs)
		}
		if requireMem && len(noMem) > 0 {
			v.add(module.StatusWarn, "no memory limit: %s", strings.Join(noMem, ", "))
		}
	}
	return v.result("container.limits", "container limits fit the host")
}

// --- networks ---

type route struct {
	Dst string `json:"dst"`
	Dev string `json:"dev"`
}

// containerDev reports whether a host interface belongs to a container
// network.
func containerDev(dev string, bridges map[string]bool) bool {
	if bridges[dev] {
		return true
	}
	for _, p := range []string{"docker", "br-", "podman", "cni", "veth", "flannel", "cali", "cilium", "weave", "kube"} {
		if strings.HasPrefix(dev, p) {
			return true
		}
	}
	return false
}

func (h *host) checkSubnets(ctx context.Context, x exec) module.CheckResult {
	v := newVerdict()
	type net struct {
		who      string
		prefix   netip.Prefix
		rootless bool
	}
	var nets []net
	bridges := map[string]bool{}
	for _, s := range h.snaps {
		for _, n := range s.Networks {
			if n.Bridge != "" {
				bridges[n.Bridge] = true
			}
			for _, sn := range n.Subnets {
				if p, err := netip.ParsePrefix(sn); err == nil && p.Addr().Is4() {
					nets = append(nets, net{s.Runtime.ID + " network " + n.Name, p.Masked(), s.Runtime.Rootless})
				}
			}
		}
	}
	if len(nets) == 0 {
		return skip("container.subnets", "no container networks with IPv4 subnets")
	}
	for i := range nets {
		for j := i + 1; j < len(nets); j++ {
			a, b := nets[i], nets[j]
			// Rootless networks live in the user's own namespace, apart
			// from rootful ones and from each other's runtime.
			sameRuntime := strings.SplitN(a.who, " ", 2)[0] == strings.SplitN(b.who, " ", 2)[0]
			if a.prefix.Overlaps(b.prefix) && !sameRuntime && !a.rootless && !b.rootless {
				v.add(module.StatusWarn, "%s (%s) overlaps %s (%s)", a.who, a.prefix, b.who, b.prefix)
			}
		}
	}
	out, err := x.run(ctx, CmdRoutes, false)
	var routes []route
	if err == nil {
		err = json.Unmarshal([]byte(out), &routes)
	}
	if err != nil {
		r := v.result("container.subnets", "")
		if r.Status == module.StatusPass {
			return skip("container.subnets", "host routes not read: "+err.Error())
		}
		return r
	}
	for _, rt := range routes {
		if rt.Dst == "default" || containerDev(rt.Dev, bridges) {
			continue
		}
		dst := rt.Dst
		if !strings.Contains(dst, "/") {
			dst += "/32"
		}
		p, err := netip.ParsePrefix(dst)
		if err != nil || p.Bits() == 0 {
			continue
		}
		for _, n := range nets {
			if n.prefix.Overlaps(p) {
				v.add(module.StatusFail, "%s (%s) overlaps the host's route to %s via %s: hosts there are unreachable from containers on it", n.who, n.prefix, rt.Dst, rt.Dev)
			}
		}
	}
	return v.result("container.subnets", fmt.Sprintf("%d container subnets clear of the host's routes and each other", len(nets)))
}

// Commands that read Docker's firewall rules (root).
const (
	CmdIptablesForward = "iptables -S FORWARD"
	CmdNftTables       = "nft list tables"
)

func (h *host) checkForwarding(ctx context.Context, x exec) module.CheckResult {
	v := newVerdict()
	checked := false
	for _, s := range h.snaps {
		f := s.Runtime.IPv4Forwarding
		if !rootful(s.Runtime) || f == nil {
			continue
		}
		checked = true
		if !*f {
			v.add(module.StatusFail, "%s reports IPv4 forwarding off: containers on bridge networks cannot reach other hosts (set net.ipv4.ip_forward = 1 in /etc/sysctl.d)", s.Runtime.ID)
		}
		// Docker's own rules: a firewall reload or an nft flush can remove
		// them, after which container traffic is dropped or not NATed.
		fb := s.Runtime.FirewallBackend
		if s.Runtime.Name != "docker" || fb == "" || !x.sudo && x.uid != 0 {
			continue
		}
		switch {
		case strings.Contains(fb, "nftables"):
			out, err := x.run(ctx, CmdNftTables, true)
			if err == nil && !strings.Contains(out, "docker-bridges") {
				v.add(module.StatusFail, "Docker uses nftables but its docker-bridges tables are gone (nft flush or firewall reload?): restart docker")
			}
		case strings.Contains(fb, "iptables"):
			out, err := x.run(ctx, CmdIptablesForward, true)
			if err == nil && strings.Contains(out, "-P FORWARD DROP") && !strings.Contains(out, "DOCKER") {
				v.add(module.StatusFail, "the FORWARD chain drops by default and has no DOCKER rules (wiped by a firewall reload?): restart docker")
			}
		}
	}
	if !checked {
		return skip("container.forwarding", "no rootful runtime reported its forwarding state")
	}
	return v.result("container.forwarding", "IPv4 forwarding is on for rootful runtimes")
}

// --- MTU and DNS ---

type link struct {
	Name   string `json:"ifname"`
	MTU    int    `json:"mtu"`
	Master string `json:"master"`
}

// userNet reports network modes whose traffic leaves through a userspace
// proxy (pasta, slirp4netns) or the host's own stack, not a bridge: their
// interface MTU says nothing about the wire.
func userNet(mode string) bool {
	return mode == "host" || mode == "none" || mode == "pasta" || mode == "slirp4netns" ||
		strings.HasPrefix(mode, "container:") || strings.HasPrefix(mode, "ns:")
}

func (h *host) checkMTU(ctx context.Context, x exec) module.CheckResult {
	v := newVerdict()
	mtus := map[string]int{}
	uplink := ""
	if ns := h.hostNetns; ns != nil {
		for _, i := range ns.Interfaces {
			mtus[i.Name] = i.MTU
		}
		for _, r := range ns.Routes {
			if r.Dst == "default" && uplink == "" {
				uplink = r.Dev
			}
		}
	} else {
		out, err := x.run(ctx, CmdLinks, false)
		var links []link
		if err == nil && json.Unmarshal([]byte(out), &links) == nil {
			for _, l := range links {
				mtus[l.Name] = l.MTU
			}
		}
		if out, err := x.run(ctx, CmdRoutes, false); err == nil {
			var routes []route
			if json.Unmarshal([]byte(out), &routes) == nil {
				for _, r := range routes {
					if r.Dst == "default" && uplink == "" {
						uplink = r.Dev
					}
				}
			}
		}
	}
	up := mtus[uplink]
	h.uplink, h.uplinkMTU = uplink, up
	if up == 0 {
		return skip("container.mtu", "the host's default route interface was not found")
	}
	for _, s := range h.snaps {
		if !rootful(s.Runtime) {
			continue
		}
		for _, n := range s.Networks {
			mtu := n.MTU
			if m, ok := mtus[n.Bridge]; ok && n.Bridge != "" {
				mtu = m
			}
			if n.Driver == "bridge" && mtu > up {
				v.add(module.StatusWarn, "%s network %s (%s) has MTU %d, above the uplink %s's %d", s.Runtime.ID, n.Name, n.Bridge, mtu, uplink, up)
			}
		}
	}
	read := 0
	h.each(func(s *container.Snapshot, c *container.Container, name string) {
		if !c.Running() || userNet(c.NetworkMode) || c.Netns == nil || c.Netns.Error != "" {
			return
		}
		read++
		for _, i := range c.Netns.Interfaces {
			if i.Name == "lo" || !i.Up {
				continue
			}
			if i.MTU > up {
				v.add(module.StatusFail, "%s %s has MTU %d, above the uplink %s's %d: large packets to other hosts are dropped unless path MTU discovery works end to end", name, i.Name, i.MTU, uplink, up)
			}
		}
	})
	r := v.result("container.mtu", fmt.Sprintf("container networks fit the uplink %s's MTU %d", uplink, up))
	if read > 0 && r.Status == module.StatusPass {
		r.Message += " (" + plural(read, "container") + " read)"
	} else if read == 0 && r.Status == module.StatusPass {
		r.Message += "; container interfaces not read (" + h.collectorReason() + ")"
	}
	return r
}

func (h *host) collectorReason() string {
	switch {
	case h.collector.Ran:
		return "the collector could not enter their namespaces"
	case h.collector.Error != "":
		return "collector: " + h.collector.Error
	case h.collector.Reason != "":
		return h.collector.Reason
	}
	return "collector not run"
}

func (h *host) checkDNS() module.CheckResult {
	v := newVerdict()
	read := 0
	h.each(func(_ *container.Snapshot, c *container.Container, name string) {
		if !c.Running() || c.NetworkMode == "host" || c.NetworkMode == "none" || c.Netns == nil || c.Netns.DNS == nil {
			return
		}
		read++
		ns := c.Netns.DNS.Nameservers
		if len(ns) == 0 {
			v.add(module.StatusFail, "%s has no nameserver in its resolv.conf", name)
			return
		}
		for _, s := range ns {
			a, err := netip.ParseAddr(s)
			// Docker's embedded resolver on user networks is 127.0.0.11.
			if err == nil && a.IsLoopback() && s != "127.0.0.11" {
				v.add(module.StatusFail, "%s uses nameserver %s, a loopback address inside the container where no resolver listens (copied from the host's stub resolver?)", name, s)
			}
		}
	})
	if read == 0 {
		return skip("container.dns", "container resolv.conf not read ("+h.collectorReason()+")")
	}
	return v.result("container.dns", fmt.Sprintf("%d containers have usable nameservers", read))
}

// --- disk and logs ---

type dfRow struct {
	mount       string
	size, avail int64
	usedPct     float64
}

func parseDf(s string) map[string]dfRow {
	out := map[string]dfRow{}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for _, l := range lines[min(1, len(lines)):] {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		size, _ := strconv.ParseInt(f[1], 10, 64)
		used, _ := strconv.ParseInt(f[2], 10, 64)
		avail, _ := strconv.ParseInt(f[3], 10, 64)
		r := dfRow{mount: f[len(f)-1], size: size, avail: avail}
		if used+avail > 0 {
			r.usedPct = 100 * float64(used) / float64(used+avail)
		}
		out[r.mount] = r
	}
	return out
}

func (h *host) checkDisk(ctx context.Context, x exec, warnPct, failPct float64) module.CheckResult {
	v := newVerdict()
	var roots []string
	for _, s := range h.snaps {
		if s.Runtime.DataRoot != "" && !slices.Contains(roots, s.Runtime.DataRoot) {
			roots = append(roots, s.Runtime.DataRoot)
		}
	}
	if len(roots) == 0 {
		return skip("container.disk", "no runtime reported its data directory")
	}
	byRoot := map[string]dfRow{}
	for _, r := range roots {
		out, err := x.run(ctx, CmdDf(r), false)
		if err != nil {
			v.add(module.StatusWarn, "df %s: %v", r, err)
			continue
		}
		for _, row := range parseDf(out) {
			byRoot[r] = row
		}
	}
	for _, s := range h.snaps {
		row, ok := byRoot[s.Runtime.DataRoot]
		if !ok {
			continue
		}
		where := fmt.Sprintf("%s data root %s (on %s)", s.Runtime.ID, s.Runtime.DataRoot, row.mount)
		switch {
		case row.usedPct >= failPct:
			v.add(module.StatusFail, "%s is %.0f%% full", where, row.usedPct)
		case row.usedPct >= warnPct:
			v.add(module.StatusWarn, "%s is %.0f%% full", where, row.usedPct)
		}
		var unused int64
		for _, im := range s.Images {
			if im.Containers == 0 {
				unused += im.Size
			}
		}
		if row.size > 0 && 100*float64(unused)/float64(row.size) >= defaultReclaimWarnPct {
			v.add(module.StatusWarn, "%s: unused images hold %s (%.0f%% of the filesystem); prune them", s.Runtime.ID, bytesHuman(unused), 100*float64(unused)/float64(row.size))
		}
	}
	return v.result("container.disk", "container storage has room")
}

func (h *host) checkLogs(ctx context.Context, x exec, maxMB int) module.CheckResult {
	v := newVerdict()
	type logFile struct {
		name string
		root bool
	}
	files := map[string]logFile{}
	saw := false
	for _, s := range h.snaps {
		for i := range s.Containers {
			c := &s.Containers[i]
			name := s.Runtime.ID + "/" + c.Name
			if c.LogDriver == "json-file" {
				saw = true
				if c.LogMaxSize == "" {
					v.add(module.StatusWarn, "%s logs to json-file with no max-size, so its log grows without limit", name)
				}
			}
			if c.LogPath != "" && maxMB > 0 {
				files[c.LogPath] = logFile{name, rootful(s.Runtime)}
			}
		}
	}
	// Sizes: rootful runtimes keep logs root-only, so read them with sudo
	// when allowed; skip quietly when not.
	for _, root := range []bool{false, true} {
		var paths []string
		for p, f := range files {
			if f.root == root {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 || root && !x.sudo && x.uid != 0 {
			continue
		}
		sort.Strings(paths)
		out, _ := x.run(ctx, CmdLogSizes(paths), root)
		for _, line := range strings.Split(out, "\n") {
			sz, p, ok := strings.Cut(strings.TrimSpace(line), " ")
			n, err := strconv.ParseInt(sz, 10, 64)
			if !ok || err != nil {
				continue
			}
			saw = true
			if f, ok := files[p]; ok && n > int64(maxMB)<<20 {
				v.add(module.StatusWarn, "%s log is %s (over %d MB)", f.name, bytesHuman(n), maxMB)
			}
		}
	}
	if !saw && len(v.notes) == 0 {
		return skip("container.logs", "no json-file logs or readable log files")
	}
	return v.result("container.logs", "container logs are bounded")
}

// --- helpers ---

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func bytesHuman(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func ago(t time.Time) string {
	d := now().Sub(t).Round(time.Minute)
	if d < time.Hour {
		return d.String()
	}
	return strconv.Itoa(int(d.Hours())) + "h"
}

// --- vulnerabilities, from scanner reports on this machine ---

var severityRank = map[string]int{"negligible": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func (h *host) checkCVEs(reports []string, failAt, warnAt string) module.CheckResult {
	if len(reports) == 0 {
		return skip("container.image-cves", "container_cve_reports not set: scan the images from nav container images --refs and point it at the JSON reports")
	}
	idx, errs := container.LoadCVEReports(reports)
	v := newVerdict()
	for _, err := range errs {
		v.add(module.StatusWarn, "report not read: %v", err)
	}
	failRank, warnRank := severityRank[strings.ToLower(failAt)], severityRank[strings.ToLower(warnAt)]
	if strings.EqualFold(failAt, "none") {
		failRank = 99
	}
	if strings.EqualFold(warnAt, "none") {
		warnRank = 99
	}
	type use struct {
		image string
		names []string
		sum   *container.CVESummary
	}
	uses := map[string]*use{}
	var order []string
	for _, s := range h.snaps {
		digests := map[string][]string{}
		for _, im := range s.Images {
			digests[im.ID] = im.Digests
		}
		for i := range s.Containers {
			c := &s.Containers[i]
			if !c.Running() {
				continue
			}
			key := s.Runtime.ID + " " + c.ImageID
			u := uses[key]
			if u == nil {
				u = &use{image: c.Image, sum: idx.Lookup(c.ImageID, digests[c.ImageID])}
				uses[key] = u
				order = append(order, key)
			}
			u.names = append(u.names, s.Runtime.ID+"/"+c.Name)
		}
	}
	scanned := 0
	for _, k := range order {
		u := uses[k]
		if u.sum == nil {
			v.add(module.StatusWarn, "no scanner report for %s (used by %s)", u.image, strings.Join(u.names, ", "))
			continue
		}
		scanned++
		worst, total := 0, 0
		var parts []string
		for _, sev := range []string{"critical", "high", "medium"} {
			if n := u.sum.Counts[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s (%d fixable)", n, sev, u.sum.Fixable[sev]))
				total += n
				if severityRank[sev] > worst {
					worst = severityRank[sev]
				}
			}
		}
		if total == 0 {
			continue
		}
		msg := fmt.Sprintf("%s (used by %s): %s per %s", u.image, strings.Join(u.names, ", "), strings.Join(parts, ", "), u.sum.Scanner)
		if len(u.sum.Examples) > 0 {
			msg += ", e.g. " + strings.Join(u.sum.Examples, " ")
		}
		switch {
		case worst >= failRank:
			v.add(module.StatusFail, "%s", msg)
		case worst >= warnRank:
			v.add(module.StatusWarn, "%s", msg)
		}
	}
	return v.result("container.image-cves", fmt.Sprintf("%d running images scanned, none at %s or worse", scanned, warnAt))
}

// sandboxCheck reports how the kernel confined the collector.
func sandboxCheck(id, sandbox string) module.CheckResult {
	warn, msg := collector.SandboxVerdict(sandbox)
	if warn {
		return module.CheckResult{ID: id, Status: module.StatusWarn, Message: msg}
	}
	return module.CheckResult{ID: id, Status: module.StatusPass, Message: msg}
}
