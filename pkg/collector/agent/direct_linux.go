package agent

import (
	"os"
	"syscall"
)

// openDirect opens read-only with O_DIRECT, falling back to a plain open
// where the file system refuses it.
func openDirect(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECT, 0)
	if err == nil {
		return f, true, nil
	}
	f, err = os.Open(path)
	return f, false, err
}
