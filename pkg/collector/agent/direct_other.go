//go:build !linux

package agent

import "os"

func openDirect(path string) (*os.File, bool, error) {
	f, err := os.Open(path)
	return f, false, err
}
