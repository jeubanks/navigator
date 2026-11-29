// Package protocol is the wire format between nav and nav-collector, the
// short-lived binary nav pushes to a Linux target, runs once and removes.
// It uses only the standard library so the collector stays small.
//
// nav writes a Request; the collector writes one Response to stdout. A
// major version change is breaking; minor additions are new task kinds,
// listed in Response.Capabilities, and new optional fields.
package protocol

import (
	"encoding/json"
	"strings"
	"time"
)

// Version is the protocol both sides speak.
const Version = "nav.collector/v1"

// Compatible reports whether a peer speaking p can be understood: the
// same name and major version ("nav.collector/v1" with any ".minor").
func Compatible(p string) bool {
	major := func(s string) string {
		if i := strings.LastIndex(s, "/v"); i >= 0 {
			if j := strings.IndexByte(s[i:], '.'); j > 0 {
				return s[:i+j]
			}
		}
		return s
	}
	return major(p) == major(Version)
}

// Task kinds.
const (
	// KindNetns reads interfaces, addresses, IPv4 routes and resolv.conf
	// in each PID's network namespace (needs root for other users'
	// processes). PID 0 is the collector's own namespace: the host's.
	KindNetns = "netns"
	// KindCgroup reads each PID's cgroup v2 memory and pids accounting.
	KindCgroup = "cgroup"
	// KindMounts finds every mount namespace other than the collector's
	// own and returns the network file systems mounted in each, with
	// mountstats read twice SampleS apart. It reads /proc only.
	KindMounts = "mounts"
	// KindStatfs calls statfs on each of Paths on its own thread and gives
	// up after TimeoutMS. A path on a hung mount blocks its thread for
	// good, so the collector may stay behind in uninterruptible sleep
	// until the server returns: nav asks for it only when told to.
	KindStatfs = "statfs"
	// KindReadProbe reads up to MB mebibytes of each existing file in
	// Paths with O_DIRECT (so the page cache does not answer) and reports
	// the throughput. It only reads: it never creates, writes or
	// truncates anything. Like statfs it may stay behind on a hung mount.
	KindReadProbe = "readprobe"
)

// Kinds are the task kinds this protocol version defines.
var Kinds = []string{KindNetns, KindCgroup, KindMounts, KindStatfs, KindReadProbe}

// Exit codes of the collector and of the scripts that run it.
const (
	ExitOK        = 0
	ExitTruncated = 2  // the response is complete JSON but cut short by a limit
	ExitNoDir     = 97 // no writable directory that allows exec
	ExitIntegrity = 98 // upload size or checksum wrong
	ExitBadSource = 96
	ExitSandbox   = 95 // the kernel cannot give the sandbox the request requires
)

// Sandbox policies (vars.collector_sandbox).
const (
	SandboxWarn  = "warn"  // run whatever Landlock gives; checks warn about gaps
	SandboxFiles = "files" // refuse to run without Landlock's file rules
	SandboxFull  = "full"  // refuse to run without file and TCP rules (Linux 6.7+)
)

// MaxTimeout bounds a request's timeout.
const MaxTimeout = 10 * time.Minute

// Request is what nav asks for.
type Request struct {
	Proto      string `json:"proto"`
	NavVersion string `json:"nav_version"`
	// Deadline is nav's clock and only for collectors that predate
	// TimeoutMS: the target's clock may be off, so a deadline from nav
	// can be already past there.
	Deadline time.Time `json:"deadline"`
	// TimeoutMS is how long the collector may run, from when it starts.
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// Sandbox is the policy: SandboxWarn (default), SandboxFiles or
	// SandboxFull.
	Sandbox string `json:"sandbox,omitempty"`
	Limits  Limits `json:"limits"`
	Tasks   []Task `json:"tasks"`
}

// Limits bound the collector on the target.
type Limits struct {
	MaxRSSMB    int `json:"max_rss_mb"`
	MaxOutputMB int `json:"max_output_mb"`
	Procs       int `json:"procs"`
	Workers     int `json:"workers"`
}

// Task is one piece of work.
type Task struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	PIDs      []int    `json:"pids,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	SampleS   int      `json:"sample_s,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
	MB        int      `json:"mb,omitempty"`
}

// Response is the collector's answer.
type Response struct {
	Proto        string   `json:"proto"`
	Collector    Build    `json:"collector"`
	Capabilities []string `json:"capabilities"`
	EUID         int      `json:"euid"`
	// Sandbox says what the kernel enforces on the collector (Landlock:
	// no file writes, no TCP), or why nothing is.
	Sandbox   string   `json:"sandbox,omitempty"`
	Results   []Result `json:"results"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Build identifies the collector binary.
type Build struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	GOARCH  string `json:"goarch"`
}

// Result is one task's outcome. Data is NetnsResult or CgroupResult.
type Result struct {
	ID         string          `json:"id"`
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	DurationMS int64           `json:"duration_ms"`
	Data       json.RawMessage `json:"data,omitempty"`
}

// NetnsResult maps a PID (as a string, for JSON) to its namespace.
type NetnsResult map[string]Netns

// Netns is what one network namespace holds.
type Netns struct {
	// Inode identifies the namespace: containers sharing one (a pod)
	// report the same.
	Inode      uint64      `json:"inode,omitempty"`
	Interfaces []Interface `json:"interfaces,omitempty"`
	Routes     []Route     `json:"routes,omitempty"`
	DNS        *DNS        `json:"dns,omitempty"`
	Error      string      `json:"error,omitempty"`
}

// Interface is one link and its addresses.
type Interface struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	Kind  string `json:"kind,omitempty"` // veth, bridge, vlan... from IFLA_INFO_KIND
	MTU   int    `json:"mtu"`
	Up    bool   `json:"up"`
	// Link is the parent's or veth peer's ifindex, in the peer's own
	// namespace for a veth.
	Link   int      `json:"link,omitempty"`
	Master int      `json:"master,omitempty"` // bridge or bond this link is a port of
	Addrs  []string `json:"addrs,omitempty"`
}

// Route is an IPv4 route in the main table.
type Route struct {
	Dst     string `json:"dst"` // "default" or a prefix
	Gateway string `json:"gateway,omitempty"`
	Dev     string `json:"dev,omitempty"`
}

// DNS is the namespace's resolv.conf as the process sees it.
type DNS struct {
	Nameservers []string `json:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty"`
}

// CgroupResult maps a PID (as a string) to its cgroup.
type CgroupResult map[string]Cgroup

// Cgroup is cgroup v2 accounting for one container.
type Cgroup struct {
	Path          string `json:"path,omitempty"`
	MemoryCurrent int64  `json:"memory_current,omitempty"`
	MemoryMax     int64  `json:"memory_max,omitempty"` // 0: no limit
	MemoryPeak    int64  `json:"memory_peak,omitempty"`
	OOM           int64  `json:"oom"`      // times the limit was hit
	OOMKill       int64  `json:"oom_kill"` // processes killed for it
	PidsCurrent   int64  `json:"pids_current,omitempty"`
	// PressureSome10 is memory PSI "some" avg10, in percent.
	PressureSome10 float64 `json:"pressure_some_avg10,omitempty"`
	Error          string  `json:"error,omitempty"`
}

// MountsResult lists the other mount namespaces and their network mounts.
type MountsResult struct {
	HostInode  uint64    `json:"host_inode"`
	Namespaces []MountNS `json:"namespaces"`
	Scanned    int       `json:"scanned"` // processes looked at
}

// MountNS is one mount namespace with network file systems in it.
type MountNS struct {
	Inode  uint64 `json:"inode"`
	PIDs   []int  `json:"pids"` // up to 5
	Comm   string `json:"comm,omitempty"`
	Cgroup string `json:"cgroup,omitempty"`
	// Mountinfo holds only the network mount lines of /proc/<pid>/mountinfo.
	Mountinfo string `json:"mountinfo"`
	// Stats and Stats2 are the mountstats blocks of those mounts, read
	// twice SampleS apart (Stats2 empty without a sample).
	Stats  string `json:"stats,omitempty"`
	Stats2 string `json:"stats2,omitempty"`
}

// StatfsResult maps a path to its probe.
type StatfsResult map[string]Statfs

// Statfs is one probe of a mounted file system.
type Statfs struct {
	OK    bool   `json:"ok"`
	MS    int64  `json:"ms"`
	Hung  bool   `json:"hung,omitempty"`
	Error string `json:"error,omitempty"`
}

// ReadProbeResult maps a path to its read.
type ReadProbeResult map[string]ReadProbe

// ReadProbe is one timed read.
type ReadProbe struct {
	OK     bool    `json:"ok"`
	Bytes  int64   `json:"bytes"`
	MS     int64   `json:"ms"`
	MiBps  float64 `json:"mib_per_s"`
	Direct bool    `json:"direct"` // O_DIRECT was honoured
	Hung   bool    `json:"hung,omitempty"`
	Error  string  `json:"error,omitempty"`
}
