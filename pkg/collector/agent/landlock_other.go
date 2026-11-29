//go:build !linux

package agent

import "errors"

// Lockdown needs Linux's Landlock.
func Lockdown() (Sandbox, error) { return Sandbox{}, errors.New("landlock is Linux only") }
