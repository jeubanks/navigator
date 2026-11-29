// Package netfs is Navigator's model of network file systems on a Linux
// host (NFS and SMB mounts), with parsers for the kernel's own views of
// them: /proc/self/mountinfo, /proc/self/mountstats, /etc/fstab and kernel
// log messages.
//
// Nothing here opens a path on a network mount. A hard NFS mount whose
// server is gone blocks every process that touches it in uninterruptible
// sleep, so all of this reads kernel memory and files on local disks only.
// See docs/network-storage.md.
package netfs

import (
	"regexp"
	"strconv"
	"strings"
)

// Network file system types.
var nfsTypes = map[string]bool{"nfs": true, "nfs4": true}
var smbTypes = map[string]bool{"cifs": true, "smb3": true}

// IsNFS reports whether fstype is NFS.
func IsNFS(fstype string) bool { return nfsTypes[fstype] }

// IsSMB reports whether fstype is SMB/CIFS.
func IsSMB(fstype string) bool { return smbTypes[fstype] }

// IsNetwork reports whether fstype is a network file system nav models.
func IsNetwork(fstype string) bool { return IsNFS(fstype) || IsSMB(fstype) }

// Mount is one mounted network file system.
type Mount struct {
	Type       string            `json:"type"`
	Source     string            `json:"source"` // server:/export or //server/share
	Server     string            `json:"server"`
	Remote     string            `json:"remote"` // /export or share
	MountPoint string            `json:"mountpoint"`
	ServerAddr string            `json:"server_addr,omitempty"` // addr= option
	Version    string            `json:"version,omitempty"`
	Proto      string            `json:"proto,omitempty"`
	Hard       bool              `json:"hard"`
	ReadOnly   bool              `json:"read_only,omitempty"`
	Sec        string            `json:"sec,omitempty"`
	Options    map[string]string `json:"options"`
	InFstab    bool              `json:"in_fstab"`
	Stats      *MountStats       `json:"stats,omitempty"`
	// Namespace names the mount namespace for mounts not in the host's
	// own (a container or a service with private mounts); empty for the
	// host's.
	Namespace string `json:"namespace,omitempty"`
	// Volume is the container volume this mount backs, when its mount
	// point is a Docker or Podman volume directory.
	Volume string `json:"volume,omitempty"`
	// UsedBy lists other namespaces that see this same mount.
	UsedBy []string `json:"used_by,omitempty"`
	// Dev is the superblock's major:minor, the same in every namespace
	// that sees this mount.
	Dev string `json:"-"`
}

// Key identifies the mount across namespaces.
func (m *Mount) Key() string {
	if m.Namespace == "" {
		return m.MountPoint
	}
	return m.Namespace + ":" + m.MountPoint
}

// Label is how messages name the mount.
func (m *Mount) Label() string {
	s := m.MountPoint
	switch {
	case m.Namespace != "":
		s += " (in " + m.Namespace + ")"
	case m.Volume != "":
		s += " (volume " + m.Volume + ")"
	}
	return s
}

var volumeDir = regexp.MustCompile(`/(?:docker|containers/storage)/volumes/([^/]+)/_data$`)

// Opt returns an option's value, and whether it is set.
func (m *Mount) Opt(k string) (string, bool) {
	v, ok := m.Options[k]
	return v, ok
}

// IntOpt returns a numeric option, or def.
func (m *Mount) IntOpt(k string, def int) int {
	if v, ok := m.Options[k]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// Port is the server port the mount uses: port=, else 2049 for NFS and
// 445 for SMB.
func (m *Mount) Port() int {
	if p := m.IntOpt("port", 0); p > 0 {
		return p
	}
	if IsSMB(m.Type) {
		return 445
	}
	return 2049
}

// Address is where the server is reached: addr= when the kernel recorded
// it, else the server name.
func (m *Mount) Address() string {
	if m.ServerAddr != "" {
		return m.ServerAddr
	}
	return m.Server
}

// unescape decodes mountinfo's octal escapes (\040 for a space).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseOptions(s string) map[string]string {
	out := map[string]string{}
	for _, o := range strings.Split(s, ",") {
		if o == "" {
			continue
		}
		k, v, _ := strings.Cut(o, "=")
		out[k] = v
	}
	return out
}

// ParseMountinfo returns the network mounts in /proc/<pid>/mountinfo.
func ParseMountinfo(s string) []Mount {
	var out []Mount
	for _, line := range strings.Split(s, "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		pf, qf := strings.Fields(pre), strings.Fields(post)
		if len(pf) < 6 || len(qf) < 3 || !IsNetwork(qf[0]) {
			continue
		}
		m := Mount{Type: qf[0], Source: unescape(qf[1]), MountPoint: unescape(pf[4]), Dev: pf[2]}
		m.Options = parseOptions(pf[5])
		for k, v := range parseOptions(qf[2]) {
			m.Options[k] = v
		}
		m.fill()
		out = append(out, m)
	}
	return out
}

func (m *Mount) fill() {
	if IsSMB(m.Type) {
		rest := strings.TrimPrefix(m.Source, "//")
		m.Server, m.Remote, _ = strings.Cut(rest, "/")
		m.Version = m.Options["vers"]
		m.Sec = m.Options["sec"]
		_, soft := m.Options["soft"]
		m.Hard = !soft
	} else {
		// server:/path; IPv6 servers are [addr]:/path.
		if i := strings.Index(m.Source, ":/"); i > 0 {
			m.Server, m.Remote = strings.Trim(m.Source[:i], "[]"), m.Source[i+1:]
		}
		m.Version = m.Options["vers"]
		if m.Version == "" && m.Type == "nfs4" {
			m.Version = "4"
		}
		m.Proto = m.Options["proto"]
		m.Sec = m.Options["sec"]
		_, soft := m.Options["soft"]
		_, softerr := m.Options["softerr"]
		m.Hard = !soft && !softerr
	}
	m.ServerAddr = m.Options["addr"]
	_, m.ReadOnly = m.Options["ro"]
	if v := volumeDir.FindStringSubmatch(m.MountPoint); v != nil {
		m.Volume = v[1]
	}
}

// FstabEntry is one /etc/fstab line.
type FstabEntry struct {
	Spec, File, Type string
	Options          map[string]string
}

// ParseFstab returns the network file system entries of /etc/fstab.
func ParseFstab(s string) []FstabEntry {
	var out []FstabEntry
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || !IsNetwork(f[2]) {
			continue
		}
		out = append(out, FstabEntry{Spec: unescape(f[0]), File: unescape(f[1]), Type: f[2], Options: parseOptions(f[3])})
	}
	return out
}
