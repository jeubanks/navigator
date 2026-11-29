//go:build !linux

package agent

import "io"

// Harden does nothing off Linux; the collector only runs there.
func Harden() {}

// Watchdog does nothing off Linux.
func Watchdog(int64, io.Writer) {}
