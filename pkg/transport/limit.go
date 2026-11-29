package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
)

// DefaultOutputLimit caps what nav keeps of one command's stdout, and
// separately of its stderr, when ctx sets no limit of its own. nav holds
// output in memory, so a target printing without end must not exhaust
// the machine nav runs on.
const DefaultOutputLimit int64 = 64 << 20

// ErrOutputLimit is returned, wrapped, when a command prints more than
// its limit. The command is stopped and its output cut at the limit.
var ErrOutputLimit = errors.New("command output over the limit")

type outputLimitKey struct{}

// WithOutputLimit sets the most bytes the SSH and local transports keep
// of stdout, and of stderr, for commands run with ctx; past it they stop
// the command and return ErrOutputLimit. n <= 0 means DefaultOutputLimit.
func WithOutputLimit(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, outputLimitKey{}, n)
}

// OutputLimit is the output limit for commands run with ctx.
func OutputLimit(ctx context.Context) int64 {
	if n, _ := ctx.Value(outputLimitKey{}).(int64); n > 0 {
		return n
	}
	return DefaultOutputLimit
}

// outputCap holds a command's stdout and stderr up to a limit each, and
// closes over the first time either passes it.
type outputCap struct {
	max         int64
	over        chan struct{}
	once        sync.Once
	stdout, err capBuffer
}

func newOutputCap(ctx context.Context) *outputCap {
	c := &outputCap{max: OutputLimit(ctx), over: make(chan struct{})}
	c.stdout.c, c.err.c = c, c
	return c
}

// exceeded reports whether the command printed past the limit.
func (c *outputCap) exceeded() bool {
	select {
	case <-c.over:
		return true
	default:
		return false
	}
}

// error is the error for a command that printed past the limit.
func (c *outputCap) error() error {
	return fmt.Errorf("%w (%d bytes)", ErrOutputLimit, c.max)
}

// capBuffer is one stream. Past the limit it drops what arrives but
// accepts it, so the copying side never blocks or fails while the
// command is being stopped.
type capBuffer struct {
	buf bytes.Buffer
	c   *outputCap
}

func (b *capBuffer) Write(p []byte) (int, error) {
	room := b.c.max - int64(b.buf.Len())
	if int64(len(p)) <= room {
		return b.buf.Write(p)
	}
	if room > 0 {
		b.buf.Write(p[:room])
	}
	b.c.once.Do(func() { close(b.c.over) })
	return len(p), nil
}

func (b *capBuffer) String() string { return b.buf.String() }
