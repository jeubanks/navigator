//go:build !windows

package agent

import (
	"errors"
	"os"
	"syscall"
)

func nsInode(path string) (uint64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no inode")
	}
	return uint64(s.Ino), nil //nolint:unconvert // Ino is uint32 on some platforms
}

func statfs(path string) error {
	var s syscall.Statfs_t
	return syscall.Statfs(path, &s)
}
