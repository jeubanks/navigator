package transport

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// RunInput implements Inputter on this machine.
func (Local) RunInput(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	c := localCommand(ctx, cmd)
	var out, errb bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = bytes.NewReader(stdin), &out, &errb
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
