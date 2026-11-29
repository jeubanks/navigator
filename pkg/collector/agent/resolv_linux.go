package agent

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/jeubanks/navigator/pkg/collector/protocol"
)

// readResolv reads rel (etc/resolv.conf) under root, a container's
// /proc/<pid>/root, and parses it; nil when it cannot be read safely.
//
// The collector runs as root and the container controls what is under its
// root. A plain open would follow an absolute symlink there on the host's
// file system, and would block forever on a FIFO or trigger a device's
// open side effects. So the path is resolved inside root (openat2 with
// RESOLVE_IN_ROOT, Linux 5.6), opened non-blocking, and read only when it
// is a regular file. Older kernels get no symlinks at all.
func readResolv(root, rel string) *protocol.DNS {
	dir, err := openRoot(root)
	if err != nil {
		return nil
	}
	defer func() { _ = unix.Close(dir) }()
	return readResolvAt(dir, rel)
}

// readResolvAt is readResolv under an open root directory.
func readResolvAt(dir int, rel string) *protocol.DNS {
	f, err := openAt(dir, rel)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	return parseResolv(bufio.NewScanner(f))
}

const resolvFlags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

// openRoot opens a directory to resolve paths under.
func openRoot(root string) (int, error) {
	return unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// openAt opens rel under dir without leaving dir.
func openAt(dir int, rel string) (*os.File, error) {
	fd, err := unix.Openat2(dir, rel, &unix.OpenHow{
		Flags:   resolvFlags,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOSYS) {
		fd, err = openNoSymlinks(dir, rel)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rel), nil //nolint:gosec // fd from open
}

// openNoSymlinks walks rel from dir one component at a time, refusing
// every symlink, for kernels without openat2.
func openNoSymlinks(dir int, rel string) (int, error) {
	parts := strings.Split(filepath.Clean(rel), "/")
	cur := dir
	for i, p := range parts {
		if p == ".." || p == "" || p == "." {
			return -1, unix.EINVAL
		}
		flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i == len(parts)-1 {
			flags = resolvFlags | unix.O_NOFOLLOW
		}
		fd, err := unix.Openat(cur, p, flags, 0)
		if cur != dir {
			_ = unix.Close(cur)
		}
		if err != nil {
			return -1, err
		}
		cur = fd
	}
	return cur, nil
}
