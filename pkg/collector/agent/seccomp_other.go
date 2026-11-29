//go:build !linux

package agent

import "errors"

// Restrict needs Linux's seccomp and capabilities.
func Restrict() (caps, seccomp error) {
	err := errors.New("seccomp is Linux only")
	return err, err
}
