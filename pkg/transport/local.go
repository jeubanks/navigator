package transport

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// Local runs commands on this machine: through sh -c on Unix-like systems
// and cmd.exe /C on Windows.
type Local struct{}

// Run implements Transport.
func (Local) Run(ctx context.Context, cmd string) (Result, error) {
	return runLocal(ctx, cmd, nil)
}

// Close implements Transport.
func (Local) Close() error { return nil }

// runLocal runs cmd with stdin (none when nil), keeping at most
// OutputLimit(ctx) bytes of each output stream.
func runLocal(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	oc := newOutputCap(ctx)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-oc.over:
			cancel()
		case <-cctx.Done():
		}
	}()
	c := localCommand(cctx, cmd)
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	c.Stdout, c.Stderr = &oc.stdout, &oc.err
	err := c.Run()
	res := Result{Stdout: oc.stdout.String(), Stderr: oc.err.String()}
	if oc.exceeded() {
		res.ExitCode = -1
		return res, oc.error()
	}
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
