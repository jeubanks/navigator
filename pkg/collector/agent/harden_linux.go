package agent

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Harden makes the collector die with its parent (the shell nav's SSH
// session runs), so a dropped session never leaves it running.
func Harden() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0)
}

// Watchdog exits the process when its resident memory passes limit.
func Watchdog(limit int64, stderr io.Writer) {
	page := int64(os.Getpagesize())
	for {
		time.Sleep(200 * time.Millisecond)
		b, err := os.ReadFile("/proc/self/statm")
		if err != nil {
			return
		}
		f := strings.Fields(string(b))
		if len(f) < 2 {
			return
		}
		rss, _ := strconv.ParseInt(f[1], 10, 64)
		if rss*page > limit {
			_, _ = fmt.Fprintf(stderr, "nav-collector: resident memory %d MiB over the %d MiB limit; stopping\n", rss*page>>20, limit>>20)
			os.Exit(3)
		}
	}
}
