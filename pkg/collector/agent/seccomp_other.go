//go:build !linux

package agent

import "errors"

// errNotLinux is a variable, not a constant result, so callers' nil
// checks stay meaningful to linters on every platform.
var errNotLinux = errors.New("seccomp and capabilities are Linux only")

// Restrict needs Linux's seccomp and capabilities.
func Restrict() (caps, seccomp error) { return errNotLinux, errNotLinux }
