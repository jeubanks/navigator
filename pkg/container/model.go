// Package container is Navigator's vendor-neutral model of container
// runtimes (Docker, Podman) on a host, and the read-only ways to fill it:
// the runtime's API on its unix socket (forwarded over SSH by the caller)
// or the runtime's CLI. Both paths produce the same Snapshot.
//
// Everything here is read-only. The API client sends only GET requests to
// a fixed list of paths and refuses anything else before sending.
package container

import (
	"time"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// Runtime IDs. A host can run several at once; rootless Podman is per user.
const (
	Docker         = "docker"
	Podman         = "podman"
	PodmanRootless = "podman-rootless"
)

// Snapshot is what one runtime reports.
type Snapshot struct {
	Runtime    Runtime     `json:"runtime"`
	Containers []Container `json:"containers"`
	Networks   []Network   `json:"networks,omitempty"`
	Images     []Image     `json:"images,omitempty"`
}

// Runtime describes the engine itself.
type Runtime struct {
	ID         string `json:"id"`   // docker, podman, podman-rootless
	Name       string `json:"name"` // docker or podman
	Rootless   bool   `json:"rootless,omitempty"`
	Version    string `json:"version,omitempty"`
	APIVersion string `json:"api_version,omitempty"`
	// Via is how it was read: "socket" or "cli" (with "sudo" when through
	// sudo).
	Via    string `json:"via"`
	Socket string `json:"socket,omitempty"`

	DataRoot       string `json:"data_root,omitempty"`
	StorageDriver  string `json:"storage_driver,omitempty"`
	LogDriver      string `json:"log_driver,omitempty"`
	CgroupDriver   string `json:"cgroup_driver,omitempty"`
	CgroupVersion  string `json:"cgroup_version,omitempty"`
	IPv4Forwarding *bool  `json:"ipv4_forwarding,omitempty"`
	// FirewallBackend is Docker's: iptables, nftables, or with +firewalld.
	FirewallBackend string `json:"firewall_backend,omitempty"`
	CPUs            int    `json:"cpus,omitempty"`
	MemTotal        int64  `json:"mem_total_bytes,omitempty"`
}

// Container is one container, running or not.
type Container struct {
	ID       string    `json:"id"` // 12 hex digits
	Name     string    `json:"name"`
	Image    string    `json:"image,omitempty"`    // reference it was started from
	ImageID  string    `json:"image_id,omitempty"` // 12 hex digits
	Pod      string    `json:"pod,omitempty"`      // Podman pod, or Compose project
	Created  time.Time `json:"created,omitzero"`
	State    string    `json:"state"` // created, running, paused, restarting, exited, dead
	ExitCode int       `json:"exit_code,omitempty"`
	Error    string    `json:"error,omitempty"`
	// StartedAt and FinishedAt are zero when unknown or never.
	StartedAt     time.Time `json:"started_at,omitzero"`
	FinishedAt    time.Time `json:"finished_at,omitzero"`
	RestartCount  int       `json:"restart_count"`
	RestartPolicy string    `json:"restart_policy,omitempty"`
	OOMKilled     bool      `json:"oom_killed,omitempty"`
	Health        string    `json:"health,omitempty"` // healthy, unhealthy, starting; empty: no check
	HealthFailing int       `json:"health_failing_streak,omitempty"`

	Limits      Limits   `json:"limits,omitzero"`
	Privileged  bool     `json:"privileged,omitempty"`
	CapAdd      []string `json:"cap_add,omitempty"`
	User        string   `json:"user,omitempty"`
	NetworkMode string   `json:"network_mode,omitempty"`
	Networks    []Attach `json:"networks,omitempty"`
	Ports       []Port   `json:"ports,omitempty"`
	Mounts      []Mount  `json:"mounts,omitempty"`

	LogDriver  string `json:"log_driver,omitempty"`
	LogMaxSize string `json:"log_max_size,omitempty"`
	LogPath    string `json:"log_path,omitempty"`

	// Env holds variable names; values only when not redacted.
	Env    []string          `json:"env,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`

	// PID is the container's main process on the host, 0 when stopped.
	PID int `json:"pid,omitempty"`
	// Netns and Cgroup come from the collector, when it ran.
	Netns  *protocol.Netns  `json:"netns,omitempty"`
	Cgroup *protocol.Cgroup `json:"cgroup,omitempty"`
}

// Running reports whether the container's processes are up.
func (c *Container) Running() bool { return c.State == "running" || c.State == "paused" }

// Limits are the container's resource limits; zero means none.
type Limits struct {
	MemoryBytes     int64   `json:"memory_bytes,omitempty"`
	MemorySwapBytes int64   `json:"memory_swap_bytes,omitempty"`
	CPUs            float64 `json:"cpus,omitempty"`
	Pids            int64   `json:"pids,omitempty"`
}

// Attach is a container's endpoint on a network.
type Attach struct {
	Network string `json:"network"`
	Address string `json:"address,omitempty"` // CIDR
	Gateway string `json:"gateway,omitempty"`
	MAC     string `json:"mac,omitempty"`
}

// Port is a published port.
type Port struct {
	HostIP        string `json:"host_ip"` // 0.0.0.0 or :: for all
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
}

// AllAddresses reports whether the port listens on every host address.
func (p Port) AllAddresses() bool {
	return p.HostIP == "" || p.HostIP == "0.0.0.0" || p.HostIP == "::"
}

// Mount is a volume, bind or tmpfs mount.
type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination"`
	ReadOnly    bool   `json:"read_only,omitempty"`
}

// Network is a runtime network.
type Network struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Driver   string   `json:"driver"`
	Subnets  []string `json:"subnets,omitempty"`
	Gateways []string `json:"gateways,omitempty"`
	Bridge   string   `json:"bridge,omitempty"` // host interface, when known
	MTU      int      `json:"mtu,omitempty"`    // 0: driver default
	Internal bool     `json:"internal,omitempty"`
	IPv6     bool     `json:"ipv6,omitempty"`
}

// Image is a local image.
type Image struct {
	ID      string    `json:"id"` // 12 hex digits
	Tags    []string  `json:"tags,omitempty"`
	Digests []string  `json:"digests,omitempty"`
	Created time.Time `json:"created,omitzero"`
	Size    int64     `json:"size_bytes,omitempty"`
	// Containers counts containers using it (running or not); -1 unknown.
	Containers int `json:"containers"`
}
