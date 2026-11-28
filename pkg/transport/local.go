package transport

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// Local runs commands on this machine through sh -c.
type Local struct{}

// Run implements Transport.
func (Local) Run(ctx context.Context, cmd string) (Result, error) {
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, nil
	}
	return res, err
}

// Close implements Transport.
func (Local) Close() error { return nil }
