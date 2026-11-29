package agent

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Landlock system calls (the same numbers on amd64 and arm64).
const (
	sysLandlockCreateRuleset = 444
	sysLandlockRestrictSelf  = 446
	landlockVersionFlag      = 1 // LANDLOCK_CREATE_RULESET_VERSION
	prSetNoNewPrivs          = 38
)

// Landlock filesystem rights that change anything (ABI 1 to 5). Execute,
// read-file and read-dir are left out, so the collector can still read
// /proc and /sys.
const (
	llWriteFile  = 1 << 1
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeChar   = 1 << 6
	llMakeDir    = 1 << 7
	llMakeReg    = 1 << 8
	llMakeSock   = 1 << 9
	llMakeFifo   = 1 << 10
	llMakeBlock  = 1 << 11
	llMakeSym    = 1 << 12
	llRefer      = 1 << 13 // ABI 2
	llTruncate   = 1 << 14 // ABI 3
	llIoctlDev   = 1 << 15 // ABI 5
	llBindTCP    = 1 << 0  // network, ABI 4
	llConnectTCP = 1 << 1
)

type landlockAttr struct {
	fs, net uint64
}

// Lockdown asks the kernel to forbid this process, on every thread, from
// creating, writing, renaming or removing any file and, where the kernel
// supports it, from binding or connecting TCP sockets: the collector never
// needs either, so a bug or a hijack cannot use them. It returns what it
// enforced, or an error when the kernel has no Landlock (then nothing is
// enforced and the collector runs as before).
func Lockdown() (string, error) {
	abi, _, e := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockVersionFlag)
	if e != 0 {
		return "", fmt.Errorf("landlock unavailable: %w", e)
	}
	attr := landlockAttr{fs: llWriteFile | llRemoveDir | llRemoveFile | llMakeChar | llMakeDir | llMakeReg | llMakeSock | llMakeFifo | llMakeBlock | llMakeSym}
	if abi >= 2 {
		attr.fs |= llRefer
	}
	if abi >= 3 {
		attr.fs |= llTruncate
	}
	if abi >= 5 {
		attr.fs |= llIoctlDev
	}
	size := unsafe.Sizeof(attr.fs)
	what := "no file writes"
	if abi >= 4 {
		attr.net = llBindTCP | llConnectTCP
		size = unsafe.Sizeof(attr)
		what += ", no TCP"
	}
	fd, _, e := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return "", fmt.Errorf("landlock ruleset: %w", e)
	}
	defer func() { _ = syscall.Close(int(fd)) }()
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return "", fmt.Errorf("no_new_privs: %w", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, fd, 0, 0); e != 0 {
		return "", fmt.Errorf("landlock restrict: %w", e)
	}
	return fmt.Sprintf("landlock ABI %d: %s", abi, what), nil
}
