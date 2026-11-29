package agent

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What Landlock cannot stop, a seccomp filter and a smaller capability
// set do: a hijacked root collector could otherwise reach the Docker
// socket or D-Bus, send UDP, change routes over netlink, ptrace or signal
// other processes, mount, or run programs.
//
// The filter is a deny-list, not an allow-list: the Go runtime's own
// syscalls change between releases, and a filter that missed one would
// kill the collector on some host. What is denied returns EPERM (ENOSYS
// for clone3, so a caller falls back to clone); a syscall from another
// architecture kills the process.

// deniedSyscalls are refused outright. archDenied adds the ones only one
// architecture has.
var deniedSyscalls = []uintptr{
	// Other processes.
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_KCMP,
	unix.SYS_PIDFD_OPEN, unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_TKILL,
	unix.SYS_PROCESS_MADVISE, unix.SYS_MOVE_PAGES, unix.SYS_MIGRATE_PAGES,
	unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
	// Programs, mounts, namespaces.
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT,
	unix.SYS_CHROOT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_FSOPEN, unix.SYS_FSCONFIG,
	unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR, unix.SYS_UNSHARE,
	// Handles that reach outside a container's root.
	unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
	// The kernel itself.
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE,
	unix.SYS_DELETE_MODULE, unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_REBOOT,
	unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME,
	unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_CLOCK_ADJTIME, unix.SYS_ADJTIMEX,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_USERFAULTFD,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_QUOTACTL, unix.SYS_ACCT,
	// Identity and privilege.
	unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_SETREUID, unix.SYS_SETREGID, unix.SYS_SETRESUID,
	unix.SYS_SETRESGID, unix.SYS_SETFSUID, unix.SYS_SETFSGID, unix.SYS_SETGROUPS, unix.SYS_CAPSET,
	// Sockets other than netlink come from socket(2), checked below;
	// socketpair makes unix sockets.
	unix.SYS_SOCKETPAIR,
}

// Namespace flags clone(2) must not carry.
const cloneNewMask = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWTIME

// Classic BPF as seccomp reads it.
const (
	bpfLdWAbs  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	bpfJeqK    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bpfJgeK    = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	bpfJsetK   = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	bpfRetK    = unix.BPF_RET | unix.BPF_K
	offNr      = 0  // seccomp_data.nr
	offArch    = 4  // seccomp_data.arch
	offArgLow0 = 16 // low 32 bits of args[0] (little-endian on amd64 and arm64)
	retAllow   = unix.SECCOMP_RET_ALLOW
	retKill    = unix.SECCOMP_RET_KILL_PROCESS
)

func retErrno(e syscall.Errno) uint32 { return unix.SECCOMP_RET_ERRNO | uint32(e) }

type filter []unix.SockFilter

func (f *filter) stmt(code uint16, k uint32) {
	*f = append(*f, unix.SockFilter{Code: code, K: k})
}

func (f *filter) jump(code uint16, k uint32, jt, jf uint8) {
	*f = append(*f, unix.SockFilter{Code: code, K: k, Jt: jt, Jf: jf})
}

// deny returns errno for syscall nr.
func (f *filter) deny(nr uintptr, e syscall.Errno) {
	f.jump(bpfJeqK, uint32(nr), 0, 1)
	f.stmt(bpfRetK, retErrno(e))
}

// argEquals lets nr through only when its argument arg (low 32 bits)
// is v, else returns EPERM. The accumulator holds nr again afterwards
// for the following checks, since both branches return.
func (f *filter) argEquals(nr uintptr, arg int, v uint32) {
	f.jump(bpfJeqK, uint32(nr), 0, 4)
	f.stmt(bpfLdWAbs, uint32(offArgLow0+8*arg))
	f.jump(bpfJeqK, v, 0, 1)
	f.stmt(bpfRetK, retAllow)
	f.stmt(bpfRetK, retErrno(syscall.EPERM))
}

// argClear lets nr through only when none of mask's bits are set in
// argument arg.
func (f *filter) argClear(nr uintptr, arg int, mask uint32) {
	f.jump(bpfJeqK, uint32(nr), 0, 4)
	f.stmt(bpfLdWAbs, uint32(offArgLow0+8*arg))
	f.jump(bpfJsetK, mask, 1, 0)
	f.stmt(bpfRetK, retAllow)
	f.stmt(bpfRetK, retErrno(syscall.EPERM))
}

// buildFilter is the collector's filter for process pid.
func buildFilter(pid int) filter {
	var f filter
	f.stmt(bpfLdWAbs, offArch)
	f.jump(bpfJeqK, auditArch, 1, 0)
	f.stmt(bpfRetK, retKill)
	f.stmt(bpfLdWAbs, offNr)
	if x32Bit != 0 {
		// x32 syscalls on amd64 bypass every number below.
		f.jump(bpfJgeK, x32Bit, 0, 1)
		f.stmt(bpfRetK, retErrno(syscall.EPERM))
	}
	for _, nr := range append(deniedSyscalls, archDenied...) {
		f.deny(nr, syscall.EPERM)
	}
	f.deny(unix.SYS_CLONE3, syscall.ENOSYS)
	self := uint32(pid) //nolint:gosec // a pid
	f.argEquals(unix.SYS_SOCKET, 0, unix.AF_NETLINK)
	f.argEquals(unix.SYS_KILL, 0, self)
	f.argEquals(unix.SYS_TGKILL, 0, self)
	f.argEquals(unix.SYS_SETNS, 1, unix.CLONE_NEWNET)
	f.argClear(unix.SYS_CLONE, 0, cloneNewMask)
	f.stmt(bpfRetK, retAllow)
	return f
}

// Capabilities a root collector keeps: joining network namespaces
// (SYS_ADMIN) and reading files of other users, such as
// /proc/<pid>/mountstats (DAC_OVERRIDE, DAC_READ_SEARCH). Without
// NET_ADMIN, netlink and ioctls cannot change routes, links or addresses.
const keepCaps = 1<<unix.CAP_SYS_ADMIN | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH

// Restrict drops capabilities to keepCaps (those the process has) and
// installs the seccomp filter on every thread. Call it after Prepare and
// Lockdown; the filter forbids changing either afterwards.
func Restrict() (caps, seccomp error) {
	caps = dropCaps()
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return caps, fmt.Errorf("no_new_privs: %w", e)
	}
	f := buildFilter(os.Getpid())
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]} //nolint:gosec // a few hundred instructions
	// TSYNC applies the filter to every thread of the process at once.
	r, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	switch {
	case e != 0:
		return caps, fmt.Errorf("seccomp: %w", e)
	case r != 0:
		return caps, fmt.Errorf("seccomp: thread %d could not take the filter", r)
	}
	return caps, nil
}

func dropCaps() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	for i := range data {
		data[i].Effective &= uint32(keepCaps >> (32 * i))
		data[i].Permitted &= uint32(keepCaps >> (32 * i))
		data[i].Inheritable = 0
	}
	// Capabilities are per thread: set them on all of them.
	_, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if e != 0 {
		return fmt.Errorf("capset: %w", e)
	}
	return nil
}
