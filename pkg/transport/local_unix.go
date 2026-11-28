//go:build !windows

package transport

import (
	"context"
	"os/exec"
)

func localCommand(ctx context.Context, cmd string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", cmd)
}
