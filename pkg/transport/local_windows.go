//go:build windows

package transport

import (
	"context"
	"os/exec"
	"syscall"
)

func localCommand(ctx context.Context, cmd string) *exec.Cmd {
	c := exec.CommandContext(ctx, "cmd.exe")
	// Pass the command line verbatim so cmd.exe does its own quoting.
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /S /C "` + cmd + `"`}
	return c
}
