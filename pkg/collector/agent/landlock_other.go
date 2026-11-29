//go:build !linux

package agent

import "errors"

// Lockdown needs Linux's Landlock.
func Lockdown() (string, error) { return "", errors.New("landlock is Linux only") }
