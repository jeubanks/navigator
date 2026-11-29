package transport

import "context"

// RunInput implements Inputter on this machine.
func (Local) RunInput(ctx context.Context, cmd string, stdin []byte) (Result, error) {
	if stdin == nil {
		stdin = []byte{}
	}
	return runLocal(ctx, cmd, stdin)
}
