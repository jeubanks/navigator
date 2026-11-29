package agent

import (
	"os"
	"strconv"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// Prepared is what the collector opens before Lockdown. Landlock denies a
// sandboxed process the ptrace-mode access that /proc/<pid>/ns/* and
// /proc/<pid>/root need, even as root (a sandboxed process may not
// inspect one outside its sandbox), so the namespace and root handles of
// the processes the request names, and every process's mount namespace,
// are taken first. /proc/<pid>/mountinfo, mountstats, cgroup and comm
// stay readable afterwards.
type Prepared struct {
	netns map[int]*nsHandle
	mnt   *mntScan
}

// mntScan maps processes to their mount namespace inodes.
type mntScan struct {
	host    uint64
	scanned int
	byPID   map[int]uint64
}

// Prepare opens what req's tasks will need once the sandbox is on.
func Prepare(fs FS, req protocol.Request) *Prepared {
	p := &Prepared{netns: map[int]*nsHandle{}}
	for _, t := range req.Tasks {
		switch t.Kind {
		case protocol.KindNetns:
			for _, pid := range t.PIDs {
				if _, ok := p.netns[pid]; pid > 0 && !ok {
					p.netns[pid] = openNS(fs, pid)
				}
			}
		case protocol.KindMounts:
			if p.mnt == nil {
				p.mnt = scanMountNS(fs)
			}
		}
	}
	return p
}

// Close releases the handles; the process exiting does as well.
func (p *Prepared) Close() {
	if p == nil {
		return
	}
	for _, h := range p.netns {
		h.close()
	}
}

func (p *Prepared) handle(pid int) *nsHandle {
	if p == nil {
		return nil
	}
	return p.netns[pid]
}

// scanMountNS reads the mount namespace of this process and of every
// other one.
func scanMountNS(fs FS) *mntScan {
	s := &mntScan{byPID: map[int]uint64{}}
	s.host, _ = nsInode(fs.path("/proc/self/ns/mnt"))
	entries, err := os.ReadDir(fs.path("/proc"))
	if err != nil {
		return s
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		s.scanned++
		if ino, err := nsInode(fs.path("/proc/" + e.Name() + "/ns/mnt")); err == nil {
			s.byPID[pid] = ino
		}
	}
	return s
}
